// SPDX-License-Identifier: Apache-2.0
use crate::{Session, memory::AddressSpace};
use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};
use wasmtime::{Caller, FuncType, Instance, InstancePre, Linker, Result, Store, Val, ValType};

const STACK_BYTES: usize = 64 * 1024;
const THREAD_LIMIT: usize = 32;
const INVALID_HANDLE: u32 = 0xc0000008;
const INVALID_PARAMETER: u32 = 0xc000000d;
const QUOTA_EXCEEDED: u32 = 0xc0000044;

unsafe extern "C" {
    fn wani_thread_stack(vm: *mut c_void, bytes: usize, base: *mut usize, top: *mut usize) -> i32;
    fn wani_thread_stack_release(vm: *mut c_void, base: usize);
    fn wani_thread_create(
        entry: unsafe extern "system" fn(*mut c_void) -> u32,
        context: *mut c_void,
        result: *mut usize,
    ) -> i32;
    fn wani_thread_wait(handle: usize);
    fn wani_thread_close(handle: usize);
    fn wasmtime_sync_lock_acquire(lock: *mut usize);
    fn wasmtime_sync_lock_release(lock: *mut usize);
}

// An SRWLOCK protects the value. All access goes through its exclusive guard.
struct Lock<T> {
    raw: UnsafeCell<usize>,
    value: UnsafeCell<T>,
}

unsafe impl<T: Send> Sync for Lock<T> {}

impl<T> Lock<T> {
    fn new(value: T) -> Self {
        Self {
            raw: UnsafeCell::new(0),
            value: UnsafeCell::new(value),
        }
    }

    fn lock(&self) -> Guard<'_, T> {
        unsafe { wasmtime_sync_lock_acquire(self.raw.get()) };
        Guard(self, PhantomData)
    }
}

struct Guard<'a, T>(&'a Lock<T>, PhantomData<*mut ()>);

impl<T> Deref for Guard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        unsafe { &*self.0.value.get() }
    }
}

impl<T> DerefMut for Guard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.0.value.get() }
    }
}

impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {
        unsafe { wasmtime_sync_lock_release(self.0.raw.get()) };
    }
}

struct Stack {
    space: AddressSpace,
    base: usize,
    top: usize,
}

impl Drop for Stack {
    fn drop(&mut self) {
        unsafe { wani_thread_stack_release(self.space.vm(), self.base) };
    }
}

type ThreadOutcome = Result<(u32, u64)>;

struct Thread {
    handle: usize,
    outcome: Arc<Lock<Option<ThreadOutcome>>>,
}

impl Thread {
    fn join(self) -> ThreadOutcome {
        unsafe { wani_thread_wait(self.handle) };
        self.outcome.lock().take().unwrap()
    }
}

impl Drop for Thread {
    fn drop(&mut self) {
        unsafe { wani_thread_close(self.handle) };
    }
}

struct Registry {
    next_id: u32,
    closing: bool,
    unreaped: usize,
    threads: Vec<(u32, Thread)>,
}

pub(crate) struct ThreadGroup {
    instance: InstancePre<Session>,
    registry: Lock<Registry>,
    space: AddressSpace,
    address_bits: u32,
    tls: Option<TlsLayout>,
}

pub(crate) struct TlsLayout {
    size: usize,
    alignment: usize,
}

impl TlsLayout {
    pub(crate) fn read(
        instance: &Instance,
        store: &mut Store<Session>,
        address_bits: u32,
    ) -> Result<Option<Self>> {
        if instance.get_func(&mut *store, "__wasm_init_tls").is_none() {
            return Ok(None);
        }
        let mut read = |name| -> Result<usize> {
            let global = instance
                .get_global(&mut *store, name)
                .ok_or_else(|| wasmtime::format_err!("module did not export {name}"))?;
            match (address_bits, global.get(&mut *store)) {
                (32, Val::I32(value)) => Ok(value as u32 as usize),
                (64, Val::I64(value)) => Ok(value as usize),
                _ => wasmtime::bail!("invalid WANI TLS global {name}"),
            }
        };
        let size = read("__tls_size")?;
        let alignment = read("__tls_align")?;
        if address_bits == 32 {
            instance.get_typed_func::<u32, ()>(&mut *store, "__wasm_init_tls")?;
        } else {
            instance.get_typed_func::<u64, ()>(&mut *store, "__wasm_init_tls")?;
        }
        if size == 0 {
            return Ok(None);
        }
        wasmtime::ensure!(
            size <= u32::MAX as usize
                && alignment.is_power_of_two()
                && alignment <= u32::MAX as usize,
            "invalid WANI TLS layout"
        );
        Ok(Some(Self { size, alignment }))
    }
}

impl ThreadGroup {
    pub(crate) fn new(
        instance: InstancePre<Session>,
        space: AddressSpace,
        address_bits: u32,
        tls: Option<TlsLayout>,
    ) -> Self {
        Self {
            instance,
            registry: Lock::new(Registry {
                next_id: 2,
                closing: false,
                unreaped: 0,
                threads: Vec::new(),
            }),
            space,
            address_bits,
            tls,
        }
    }

    fn spawn(
        self: &Arc<Self>,
        function: u32,
        argument: u64,
        fuel: u64,
    ) -> core::result::Result<u32, u32> {
        let mut registry = self.registry.lock();
        if registry.closing {
            return Err(INVALID_PARAMETER);
        }
        if registry.unreaped >= THREAD_LIMIT || registry.next_id == u32::MAX {
            return Err(QUOTA_EXCEEDED);
        }
        let id = registry.next_id;
        let mut base = 0;
        let mut top = 0;
        let tls_bytes = self
            .tls
            .as_ref()
            .map_or(0, |tls| tls.size + tls.alignment - 1);
        let status = unsafe {
            wani_thread_stack(
                self.space.vm(),
                STACK_BYTES + tls_bytes,
                &mut base,
                &mut top,
            )
        };
        if status < 0 {
            return Err(status as u32);
        }
        let outcome = Arc::new(Lock::new(None));
        let task = Box::new(Task {
            group: self.clone(),
            outcome: outcome.clone(),
            stack: Stack {
                space: self.space,
                base,
                top: top - tls_bytes,
            },
            id,
            function,
            argument,
            fuel,
        });
        let context = Box::into_raw(task);
        let mut handle = 0;
        let status = unsafe { wani_thread_create(thread_entry, context.cast(), &mut handle) };
        if status < 0 {
            drop(unsafe { Box::from_raw(context) });
            return Err(status as u32);
        }
        registry.next_id += 1;
        registry.unreaped += 1;
        registry.threads.push((id, Thread { handle, outcome }));
        Ok(id)
    }

    fn take(&self, id: u32) -> Option<Thread> {
        let mut registry = self.registry.lock();
        let index = registry
            .threads
            .iter()
            .position(|(candidate, _)| *candidate == id)?;
        Some(registry.threads.swap_remove(index).1)
    }

    fn join(&self, thread: Thread) -> ThreadOutcome {
        let result = thread.join();
        self.registry.lock().unreaped -= 1;
        result
    }

    pub(crate) fn finish(&self) -> Result<()> {
        {
            let mut registry = self.registry.lock();
            registry.closing = true;
        }
        let mut first_error = None;
        loop {
            let thread = self.registry.lock().threads.pop();
            let Some((_, thread)) = thread else { break };
            if let Err(error) = self.join(thread) {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}

struct Task {
    group: Arc<ThreadGroup>,
    outcome: Arc<Lock<Option<ThreadOutcome>>>,
    stack: Stack,
    id: u32,
    function: u32,
    argument: u64,
    fuel: u64,
}

impl Task {
    fn run(&self) -> ThreadOutcome {
        let group = &self.group;
        let mut store = crate::new_store(
            group.instance.module().engine(),
            group.space,
            self.id,
            self.fuel,
        )?;
        let instance = group.instance.instantiate(&mut store)?;
        store.data_mut().threads = Some(group.clone());
        let stack = instance
            .get_global(&mut store, "__stack_pointer")
            .ok_or_else(|| wasmtime::format_err!("module did not export __stack_pointer"))?;
        let top = self.stack.top;
        let tls = group
            .tls
            .as_ref()
            .map(|layout| (top + layout.alignment - 1) & !(layout.alignment - 1));
        let result = if group.address_bits == 32 {
            stack.set(&mut store, Val::I32(top as i32))?;
            if let Some(tls) = tls {
                instance
                    .get_typed_func::<u32, ()>(&mut store, "__wasm_init_tls")?
                    .call(&mut store, tls as u32)?;
            }
            let entry =
                instance.get_typed_func::<(u32, u32), u32>(&mut store, "wani_thread_start")?;
            entry.call(&mut store, (self.function, self.argument as u32))
        } else {
            stack.set(&mut store, Val::I64(top as i64))?;
            if let Some(tls) = tls {
                instance
                    .get_typed_func::<u64, ()>(&mut store, "__wasm_init_tls")?
                    .call(&mut store, tls as u64)?;
            }
            let entry =
                instance.get_typed_func::<(u32, u64), u32>(&mut store, "wani_thread_start")?;
            entry.call(&mut store, (self.function, self.argument))
        };
        let code = match (store.data().exit_code, result) {
            (Some(_), _) => wasmtime::bail!("process_exit was called on a secondary thread"),
            (None, result) => result?,
        };
        Ok((code, store.get_fuel()?))
    }
}

unsafe extern "system" fn thread_entry(context: *mut c_void) -> u32 {
    let task = unsafe { Box::from_raw(context.cast::<Task>()) };
    let result = task.run();
    *task.outcome.lock() = Some(result);
    0
}

fn write_u32(space: AddressSpace, address: usize, value: u32) -> Result<()> {
    wasmtime::WaniAddressSpace::write(&space, address, &value.to_le_bytes())
}

pub(crate) fn link(
    linker: &mut Linker<Session>,
    name: &str,
    address_bits: u32,
    space: AddressSpace,
) -> Result<bool> {
    let pointer = || {
        if address_bits == 32 {
            ValType::I32
        } else {
            ValType::I64
        }
    };
    let address = |value: &Val| match value {
        Val::I32(value) => *value as u32 as u64,
        Val::I64(value) => *value as u64,
        _ => unreachable!(),
    };
    let handler = match name {
        "thread_id" => {
            linker.func_wrap("wani_v3", name, |caller: Caller<'_, Session>| {
                caller.data().thread_id
            })?;
            return Ok(true);
        }
        "thread_spawn" => (
            true,
            FuncType::new(
                linker.engine(),
                [ValType::I32, pointer(), pointer()],
                [ValType::I32],
            ),
        ),
        "thread_join" => (
            false,
            FuncType::new(linker.engine(), [ValType::I32, pointer()], [ValType::I32]),
        ),
        _ => return Ok(false),
    };
    let (spawn, ty) = handler;
    linker.func_new("wani_v3", name, ty, move |mut caller, args, results| {
        let id = args[0].unwrap_i32() as u32;
        let output = address(args.last().unwrap()) as usize;
        let status = if let Some(group) = caller.data().threads.clone() {
            // Validate the output before creating or reaping a thread.
            space.check_writable(output, 4)?;
            if spawn {
                let fuel = caller.get_fuel()?;
                let child_fuel = fuel / 2;
                match group.spawn(id, address(&args[1]), child_fuel) {
                    Ok(thread_id) => {
                        caller.set_fuel(fuel - child_fuel)?;
                        write_u32(space, output, thread_id)?;
                        0
                    }
                    Err(error) => error,
                }
            } else if id == caller.data().thread_id {
                INVALID_PARAMETER
            } else if let Some(thread) = group.take(id) {
                let (code, unused) = group.join(thread)?;
                let fuel = caller.get_fuel()?;
                caller.set_fuel(fuel + unused)?;
                write_u32(space, output, code)?;
                0
            } else {
                INVALID_HANDLE
            }
        } else {
            INVALID_PARAMETER
        };
        results[0] = Val::I32(status as i32);
        Ok(())
    })?;
    Ok(true)
}
