// SPDX-License-Identifier: Apache-2.0
#![no_std]

extern crate alloc;

use alloc::sync::Arc;
use core::alloc::{GlobalAlloc, Layout};
use core::ffi::c_void;
use core::fmt::{self, Write};
use core::{panic::PanicInfo, ptr, slice};
use wasmtime::{Engine, Instance, Module, Store, StoreLimitsBuilder};

#[path = "../../config.rs"]
mod config;
mod memory;

unsafe extern "C" {
    fn wani_engine_alloc(bytes: usize) -> *mut u8;
    fn wani_engine_free(base: *mut u8);
    fn wani_engine_abort() -> !;
}

struct WorkerAllocator;

#[global_allocator]
static ALLOCATOR: WorkerAllocator = WorkerAllocator;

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
fn panic(_info: &PanicInfo<'_>) -> ! {
    unsafe { wani_engine_abort() }
}

// LLVM lowers floating-point remainder operations to these platform symbols.
#[unsafe(no_mangle)]
extern "C" fn fmod(x: f64, y: f64) -> f64 {
    libm::fmod(x, y)
}

#[unsafe(no_mangle)]
extern "C" fn fmodf(x: f32, y: f32) -> f32 {
    libm::fmodf(x, y)
}

fn execute(
    artifact: &[u8],
    fuel: u64,
    memory_bytes: usize,
    address_bits: u32,
    vm: *mut c_void,
) -> wasmtime::Result<i32> {
    let space = memory::AddressSpace::new(vm, memory_bytes)?;
    let mut config = config::aot_config()?;
    config.with_wani_address_space(Arc::new(space));
    let engine = Engine::new(&config)?;

    // The launcher sends the bytes produced by the pinned WANI compiler.
    let module = unsafe { Module::deserialize(&engine, artifact)? };
    let memory = module
        .get_export("memory")
        .and_then(|export| export.memory().cloned());
    wasmtime::ensure!(
        memory.is_some_and(|memory| memory.is_64() == (address_bits == 64)),
        "unexpected guest address width"
    );
    let limits = StoreLimitsBuilder::new()
        .memory_size(space.logical_limit)
        .table_elements(65_536)
        .instances(1)
        .memories(1)
        .build();
    let mut store = Store::new(&engine, limits);
    store.limiter(|limits| limits);
    store.set_fuel(fuel)?;
    let instance = Instance::new(&mut store, &module, &[])?;
    let main = instance.get_typed_func::<(), i32>(&mut store, "wani_main")?;
    main.call(&mut store, ())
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
pub unsafe extern "C" fn wani_aot_run(
    artifact: *const u8,
    artifact_bytes: usize,
    fuel: u64,
    memory_bytes: usize,
    address_bits: u32,
    vm: *mut c_void,
    exit_code: *mut u32,
    diagnostic: *mut u8,
    diagnostic_bytes: usize,
) -> bool {
    let artifact = unsafe { slice::from_raw_parts(artifact, artifact_bytes) };
    let diagnostic = unsafe { slice::from_raw_parts_mut(diagnostic, diagnostic_bytes) };
    match execute(artifact, fuel, memory_bytes, address_bits, vm) {
        Ok(code) => {
            unsafe { exit_code.write(code as u32) };
            true
        }
        Err(error) => {
            let _ = write!(Diagnostic(diagnostic), "{error:#}");
            false
        }
    }
}
