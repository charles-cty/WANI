// SPDX-License-Identifier: Apache-2.0
#![cfg_attr(feature = "native", no_std)]

#[cfg(all(feature = "native", feature = "standard"))]
compile_error!("Select exactly one WANI execution mode");
#[cfg(feature = "standard")]
extern crate wasmtime_standard as wasmtime;

extern crate alloc;

use alloc::{collections::BTreeSet, sync::Arc};
#[cfg(feature = "native")]
use core::alloc::{GlobalAlloc, Layout};
use core::ffi::{CStr, c_char, c_void};
use core::fmt::{self, Write};
use core::slice;
#[cfg(feature = "native")]
use core::{panic::PanicInfo, ptr};
use wasmtime::{
    AsContext, Engine, ExternType, FuncType, Linker, Module, Mutability, Store, StoreLimitsBuilder,
    Val, ValType,
};

#[cfg_attr(feature = "native", path = "../../config.rs")]
#[cfg_attr(feature = "standard", path = "../../standard_config.rs")]
mod config;
mod fuel;
#[cfg_attr(feature = "standard", path = "standard_memory.rs")]
mod memory;
mod threads;
mod translation;

#[cfg(feature = "native")]
unsafe extern "C" {
    fn wani_engine_alloc(bytes: usize) -> *mut u8;
    fn wani_engine_free(base: *mut u8);
    fn wani_engine_abort() -> !;
    fn wani_fault_clear();
    fn wani_fault_read(output: *mut u64) -> bool;
}

#[cfg(feature = "native")]
struct WorkerAllocator;

#[global_allocator]
#[cfg(feature = "native")]
static ALLOCATOR: WorkerAllocator = WorkerAllocator;

#[cfg(feature = "native")]
unsafe impl GlobalAlloc for WorkerAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // The NT heap aligns each allocation to 16 bytes on x64.
        if layout.align() <= 16 {
            return unsafe { wani_engine_alloc(layout.size()) };
        }
        let Some(bytes) = layout.size().checked_add(layout.align()) else {
            return ptr::null_mut();
        };
        let base = unsafe { wani_engine_alloc(bytes) };
        if base.is_null() {
            return base;
        }
        let offset = layout.align() - (base.addr() & (layout.align() - 1));
        let aligned = unsafe { base.add(offset) };
        unsafe { aligned.cast::<*mut u8>().sub(1).write(base) };
        aligned
    }

    unsafe fn dealloc(&self, base: *mut u8, layout: Layout) {
        let allocation = if layout.align() <= 16 {
            base
        } else {
            unsafe { base.cast::<*mut u8>().sub(1).read() }
        };
        unsafe { wani_engine_free(allocation) };
    }
}

#[panic_handler]
#[cfg(feature = "native")]
fn panic(_info: &PanicInfo<'_>) -> ! {
    unsafe { wani_engine_abort() }
}

// LLVM lowers floating-point remainder operations to these platform symbols.
#[unsafe(no_mangle)]
#[cfg(feature = "native")]
extern "C" fn fmod(x: f64, y: f64) -> f64 {
    libm::fmod(x, y)
}

#[unsafe(no_mangle)]
#[cfg(feature = "native")]
extern "C" fn fmodf(x: f32, y: f32) -> f32 {
    libm::fmodf(x, y)
}

#[repr(C)]
struct Import {
    signature: *const c_char,
    call: unsafe extern "C" fn(*mut c_void, *const u64, *mut u32) -> *const c_char,
}

type ImportLookup = unsafe extern "C" fn(*const u8, usize) -> *const Import;

struct Session {
    limits: wasmtime::StoreLimits,
    thread_exit_code: Option<u32>,
    thread_id: u32,
    stack: Option<threads::StackBounds>,
    threads: Option<Arc<threads::ThreadGroup>>,
    fuel: Option<Arc<fuel::Fuel>>,
    translated: alloc::collections::BTreeMap<u64, alloc::vec::Vec<wasmtime::Func>>,
}

unsafe extern "C" {
    fn wani_report_fuel(unused: u64) -> bool;
}

fn link_imports(
    store: impl AsContext<Data = Session>,
    engine: &Engine,
    module: &Module,
    address_bits: u32,
    space: memory::AddressSpace,
    find_import: Option<ImportLookup>,
    code_module: bool,
    #[cfg(feature = "standard")] shared: Option<&wasmtime::SharedMemory>,
) -> wasmtime::Result<Linker<Session>> {
    let mut linker = Linker::<Session>::new(engine);
    let mut names = BTreeSet::new();
    let vm = space.vm().expose_provenance();
    for import in module.imports() {
        if code_module && (import.module() == "env" || matches!(import.ty(), ExternType::Memory(_)))
        {
            continue;
        }
        let name = import.name();
        wasmtime::ensure!(
            import.module() == "wani_v6",
            "unknown import namespace {}",
            import.module()
        );
        if !names.insert(name) {
            continue;
        }
        if translation::link(
            &mut linker,
            name,
            import.ty(),
            address_bits,
            space,
            find_import,
        )? {
            continue;
        }
        if threads::link(&mut linker, name, address_bits, space)? {
            continue;
        }
        if let ExternType::Memory(ty) = import.ty() {
            wasmtime::ensure!(
                name == "memory" && ty.is_shared() && ty.is_64() == (address_bits == 64),
                "invalid WANI shared memory import"
            );
            #[cfg(feature = "native")]
            let memory = wasmtime::SharedMemory::new(engine, ty)?;
            #[cfg(feature = "standard")]
            let memory = shared
                .ok_or_else(|| wasmtime::format_err!("missing shared memory backing"))?
                .clone();
            linker.define(store.as_context(), "wani_v6", name, memory)?;
            continue;
        }
        let lookup = find_import.ok_or_else(|| wasmtime::format_err!("unknown import {name}"))?;
        let binding = unsafe { lookup(name.as_ptr(), name.len()).as_ref() }
            .ok_or_else(|| wasmtime::format_err!("unknown import {name}"))?;
        let signature = unsafe { CStr::from_ptr(binding.signature) }.to_bytes();
        let returns = signature[0] != b'x';
        let params = &signature[1..];
        assert!(params.len() <= 7);
        let ty = FuncType::new(
            engine,
            params.iter().map(|param| match param {
                b'i' => ValType::I32,
                b'I' => ValType::I64,
                b'p' if address_bits == 32 => ValType::I32,
                b'p' => ValType::I64,
                _ => unreachable!(),
            }),
            returns.then_some(ValType::I32),
        );
        let call = binding.call;
        let creates_process = name == "process_spawn";
        let exits_process = name == "process_exit";
        linker.func_new("wani_v6", name, ty, move |mut _caller, params, results| {
            fuel::Fuel::publish(&_caller)?;
            #[cfg(feature = "standard")]
            let _binding = memory::bind_caller(space, &mut _caller)?;
            let mut words = [0u64; 7];
            for (word, param) in words.iter_mut().zip(params) {
                *word = match param {
                    Val::I32(value) => *value as u32 as u64,
                    Val::I64(value) => *value as u64,
                    _ => unreachable!(),
                };
            }
            let mut result = 0;
            if creates_process {
                if let Some(group) = _caller.data().threads.clone() {
                    let fuel = _caller.data().fuel.clone().unwrap();
                    fuel.transfer(&mut _caller, |accounts, caller| {
                        let unused = group.reclaim_finished(accounts);
                        caller.set_fuel(caller.get_fuel()? + unused)
                    })?;
                }
            }
            let child_fuel = if creates_process {
                _caller.get_fuel()? / 2
            } else {
                0
            };
            if creates_process {
                words[3] = child_fuel;
            }
            let vm = core::ptr::with_exposed_provenance_mut(vm);
            if exits_process {
                let fuel = _caller.data().fuel.clone().unwrap();
                let unused = fuel.exit(
                    _caller.engine(),
                    _caller.data().thread_id,
                    _caller.get_fuel()?,
                );
                wasmtime::ensure!(
                    unsafe { wani_report_fuel(unused) },
                    "invalid remaining process fuel"
                );
            }
            let error = unsafe { call(vm, words.as_ptr(), &mut result) };
            if !error.is_null() {
                let message = unsafe { CStr::from_ptr(error) }.to_string_lossy();
                wasmtime::bail!("{message}");
            }
            wasmtime::ensure!(returns, "non-returning WANI import returned");
            results[0] = Val::I32(result as i32);
            Ok(())
        })?;
    }
    Ok(linker)
}

fn new_store(
    engine: &Engine,
    space: memory::AddressSpace,
    thread_id: u32,
    fuel: u64,
) -> wasmtime::Result<Store<Session>> {
    let limits = StoreLimitsBuilder::new()
        .memory_size(space.logical_limit)
        .table_elements(65_536)
        .instances(1024)
        .memories(1)
        .build();
    let mut store = Store::try_new(
        engine,
        Session {
            limits,
            thread_exit_code: None,
            thread_id,
            stack: None,
            threads: None,
            fuel: None,
            translated: alloc::collections::BTreeMap::new(),
        },
    )?;
    store.limiter(|session| &mut session.limits);
    store.set_fuel(fuel)?;
    Ok(store)
}

fn execute(
    artifact: &[u8],
    fuel: u64,
    memory_bytes: usize,
    address_bits: u32,
    vm: *mut c_void,
    find_import: Option<ImportLookup>,
) -> wasmtime::Result<u32> {
    wasmtime::ensure!(
        address_bits == if cfg!(feature = "standard") { 32 } else { 64 },
        "unexpected guest execution mode"
    );
    let space = memory::AddressSpace::new(vm, memory_bytes)?;
    let config = config::aot_config()?;
    #[cfg(feature = "standard")]
    let config = {
        let mut config = config;
        config.with_host_memory(Arc::new(space));
        config
    };
    #[cfg(feature = "native")]
    let config = {
        let mut config = config;
        config.with_wani_address_space(Arc::new(space));
        config
    };
    let engine = Engine::new(&config)?;

    // The launcher sends the bytes produced by the pinned WANI compiler.
    #[cfg(feature = "standard")]
    let (backing, artifact) = memory::split_artifact(artifact)?;
    let module = unsafe { Module::deserialize(&engine, artifact)? };
    let memory = module
        .get_export("memory")
        .and_then(|export| export.memory().cloned());
    wasmtime::ensure!(
        memory
            .as_ref()
            .is_some_and(|memory| memory.is_64() == (address_bits == 64)),
        "unexpected guest address width"
    );
    #[cfg(feature = "standard")]
    let space = {
        let mut space = space;
        space.imported_shared = module
            .imports()
            .any(|import| matches!(import.ty(), ExternType::Memory(_)));
        let memory = memory.unwrap();
        // Upstream store limiters do not intercept shared memory growth.
        // Imported memories are clamped before creation; module-defined shared
        // memories must declare a maximum within the session budget.
        wasmtime::ensure!(
            space.imported_shared
                || !memory.is_shared()
                || memory.maximum().unwrap() <= (space.logical_limit / 65536) as u64,
            "shared memory maximum exceeds the session limit"
        );
        space
    };
    let mut store = new_store(&engine, space, 1, fuel)?;
    #[cfg(feature = "standard")]
    memory::install_fault_handler(&mut store, &module, space);
    #[cfg(feature = "standard")]
    let shared = if backing.is_empty() {
        None
    } else {
        let backing = unsafe { Module::deserialize(&engine, backing)? };
        let instance = wasmtime::Instance::new(&mut store, &backing, &[])?;
        let memory = instance
            .get_shared_memory(&mut store, "memory")
            .ok_or_else(|| wasmtime::format_err!("missing backing memory export"))?;
        memory::attach_shared(space, memory.clone());
        Some(memory)
    };
    let linker = link_imports(
        &store,
        &engine,
        &module,
        address_bits,
        space,
        find_import,
        false,
        #[cfg(feature = "standard")]
        shared.as_ref(),
    )?;
    let pre = linker.instantiate_pre(&module)?;
    let spawns_threads = module.imports().any(|import| {
        import.module() == "wani_v6"
            && matches!(
                import.name(),
                "thread_spawn" | "thread_spawn_suspended" | "event_start"
            )
    });
    let control_fuel = module
        .imports()
        .any(|import| import.module() == "wani_v6" && import.name() == "event_start")
        .then_some(fuel / 16);
    if let Some(reserved) = control_fuel {
        store.set_fuel(fuel - reserved)?;
    }
    let fuel_accounts = fuel::Fuel::new(fuel, control_fuel);
    store.data_mut().fuel = Some(fuel_accounts.clone());
    fuel_accounts.install(&mut store);
    if spawns_threads {
        let has_shared_import = module.imports().any(|import| {
            import.module() == "wani_v6"
                && import.name() == "memory"
                && matches!(import.ty(), ExternType::Memory(ty) if ty.is_shared())
        });
        wasmtime::ensure!(
            has_shared_import,
            "WANI thread creation requires imported shared memory"
        );
    }
    let result = (|| {
        let instance = pre.instantiate(&mut store)?;
        let main = instance.get_typed_func::<(), i32>(&mut store, "wani_main")?;
        if spawns_threads {
            let stack = instance
                .get_global(&mut store, "__stack_pointer")
                .ok_or_else(|| wasmtime::format_err!("module did not export __stack_pointer"))?;
            let stack_type = stack.ty(&store);
            let stack_width = match stack_type.content() {
                ValType::I32 => 32,
                ValType::I64 => 64,
                _ => 0,
            };
            wasmtime::ensure!(
                stack_type.mutability() == Mutability::Var && stack_width == address_bits,
                "invalid WANI thread stack pointer"
            );
            if address_bits == 32 {
                instance.get_typed_func::<(u32, u32), u32>(&mut store, "wani_thread_start")?;
            } else {
                instance.get_typed_func::<(u32, u64), u32>(&mut store, "wani_thread_start")?;
            }
            let tls = threads::TlsLayout::read(&instance, &mut store, address_bits)?;
            store.data_mut().threads = Some(Arc::new(threads::ThreadGroup::new(
                pre,
                space,
                address_bits,
                tls,
                fuel_accounts.clone(),
            )?));
        }
        main.call(&mut store, ()).map(|code| code as u32)
    })();
    if fuel_accounts.stopping(1) {
        threads::await_process_exit();
    }
    if store.data().thread_exit_code.is_none()
        && store
            .data()
            .threads
            .as_ref()
            .is_some_and(|group| group.has_live_threads())
    {
        if let Err(error) = &result {
            // A trap can leave guest locks held. Joining threads can then wait forever.
            threads::fail_execution(&alloc::format!("Guest execution failed: {error:#}"));
        }
    }
    if let Some(code) = store.data().thread_exit_code {
        if let Some(group) = store.data().threads.clone() {
            fuel_accounts.complete(1, store.get_fuel()?);
            store.set_fuel(0)?;
            store.data_mut().thread_exit_code = Some(group.finish_primary(code));
            store.set_fuel(fuel_accounts.reclaim(1))?;
        }
    }
    if let Some(group) = store.data_mut().threads.take() {
        group.finish()?;
    }
    if result.is_ok() || store.data().thread_exit_code.is_some() {
        let unused = fuel_accounts.exit(&engine, 1, store.get_fuel()?);
        wasmtime::ensure!(
            unsafe { wani_report_fuel(unused) },
            "invalid remaining process fuel"
        );
    }
    store.data().thread_exit_code.map_or(result, Ok)
}

struct Diagnostic<'a>(&'a mut [u8]);

impl Write for Diagnostic<'_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let written = text.len().min(self.0.len() - 1);
        self.0[..written].copy_from_slice(&text.as_bytes()[..written]);
        self.0[written] = 0;
        self.0 = &mut core::mem::take(&mut self.0)[written..];
        Ok(())
    }
}

/// Runs an artifact received from the trusted compiler in the isolated worker.
///
/// # Safety
/// The artifact must be valid compiler output. All pointers must be valid for
/// the specified lengths. The diagnostic buffer must have at least one byte.
#[unsafe(no_mangle)]
unsafe extern "C" fn wani_aot_run(
    artifact: *const u8,
    artifact_bytes: usize,
    fuel: u64,
    memory_bytes: usize,
    address_bits: u32,
    vm: *mut c_void,
    find_import: Option<ImportLookup>,
    exit_code: *mut u32,
    diagnostic: *mut u8,
    diagnostic_bytes: usize,
) -> bool {
    let artifact = unsafe { slice::from_raw_parts(artifact, artifact_bytes) };
    let diagnostic = unsafe { slice::from_raw_parts_mut(diagnostic, diagnostic_bytes) };
    #[cfg(feature = "native")]
    unsafe {
        wani_fault_clear()
    };
    match execute(artifact, fuel, memory_bytes, address_bits, vm, find_import) {
        Ok(code) => {
            unsafe { exit_code.write(code) };
            true
        }
        Err(error) => {
            let mut diagnostic = Diagnostic(diagnostic);
            #[cfg(feature = "native")]
            {
                let mut fault = [0u64; 8];
                if unsafe { wani_fault_read(fault.as_mut_ptr()) } {
                    let operation = match fault[3] {
                        0 => "read",
                        1 => "write",
                        _ => "instruction",
                    };
                    let _ = write!(
                        diagnostic,
                        "VEH: code={:#x} pc={:#x} thread={} operation={} address={:#x} state={:#x} protection={:#x} io_status={:#x}\n",
                        fault[0],
                        fault[1],
                        fault[2],
                        operation,
                        fault[4],
                        fault[5],
                        fault[6],
                        fault[7]
                    );
                }
            }
            let _ = write!(diagnostic, "{error:#}");
            false
        }
    }
}
