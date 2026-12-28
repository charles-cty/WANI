// SPDX-License-Identifier: Apache-2.0
use crate::{
    Session,
    fuel::{Accounts, Fuel},
    memory::AddressSpace,
};
use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, Ordering};
use wasmtime::{
    AsContextMut, Caller, FuncType, Instance, InstancePre, Linker, Result, Store, Val, ValType,
};

const STACK_BYTES: usize = 64 * 1024;
const THREAD_LIMIT: usize = 32;
const INVALID_HANDLE: u32 = 0xc0000008;
const INVALID_PARAMETER: u32 = 0xc000000d;
const QUOTA_EXCEEDED: u32 = 0xc0000044;
const TIMEOUT: u32 = 0x102;
const STILL_ACTIVE: u32 = 259;
const MAX_THREAD_ID: u32 = 0x3fff_ffef;

unsafe extern "C" {
    fn wani_control_stop();
    fn wani_control_failure(message: *const u8, bytes: usize) -> !;
    fn wani_thread_stack(
        vm: *mut c_void,
        bytes: usize,
        base: *mut usize,
        limit: *mut usize,
        top: *mut usize,
    ) -> i32;
    fn wani_thread_stack_release(vm: *mut c_void, base: usize);
    fn wani_thread_create(
        id: u32,
        entry: unsafe extern "system" fn(*mut c_void) -> u32,
        context: *mut c_void,
        suspended: bool,
        result: *mut usize,
    ) -> i32;
    fn wani_native_thread_wait(handle: usize, timed: bool, ticks: i64) -> u32;
    fn wani_native_thread_close(id: u32);
    fn wani_native_thread_resume(handle: usize, previous: *mut u32) -> u32;
    fn wani_native_thread_priority(handle: usize, set: bool, priority: *mut i32) -> u32;
    fn wasmtime_sync_lock_acquire(lock: *mut usize);
    fn wasmtime_sync_lock_release(lock: *mut usize);
}

pub(crate) fn fail_execution(message: &str) -> ! {
    unsafe { wani_control_failure(message.as_ptr(), message.len()) }
}

pub(crate) fn await_process_exit() -> ! {
    // Waiting on the current native thread ends only when the process exits.
    assert_eq!(
        unsafe { wani_native_thread_wait(-2isize as usize, false, 0) },
        0
    );
    unreachable!()
}

pub(crate) fn wait_for_fuel_publication() {
    assert_eq!(
        unsafe { wani_native_thread_wait(-2isize as usize, true, -10_000) },
        TIMEOUT
    );
}

// An SRWLOCK protects the value. All access goes through its exclusive guard.
pub(crate) struct Lock<T> {
    raw: UnsafeCell<usize>,
    value: UnsafeCell<T>,
}

unsafe impl<T: Send> Sync for Lock<T> {}

impl<T> Lock<T> {
    pub(crate) fn new(value: T) -> Self {
        Self {
            raw: UnsafeCell::new(0),
            value: UnsafeCell::new(value),
        }
    }

    pub(crate) fn lock(&self) -> Guard<'_, T> {
        unsafe { wasmtime_sync_lock_acquire(self.raw.get()) };
        Guard(self, PhantomData)
    }
}

pub(crate) struct Guard<'a, T>(&'a Lock<T>, PhantomData<*mut ()>);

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

#[derive(Clone, Copy)]
pub(crate) struct StackBounds {
    base: usize,
    limit: usize,
    top: usize,
}

struct Stack {
    space: AddressSpace,
    bounds: StackBounds,
}

impl Drop for Stack {
    fn drop(&mut self) {
        unsafe { wani_thread_stack_release(self.space.vm(), self.bounds.base) };
    }
}

struct ThreadExit {
    code: u32,
    error: Option<wasmtime::Error>,
}

type ThreadOutcome = Result<(u32, u64)>;

struct Thread {
    id: u32,
    handle: usize,
    outcome: Arc<Lock<ThreadExit>>,
    suspended: Lock<bool>,
    cancelled: Arc<AtomicBool>,
    control: bool,
}

impl Thread {
    fn resume(&self) -> core::result::Result<u32, u32> {
        let mut suspended = self.suspended.lock();
        if !*suspended {
            return Ok(0);
        }
        let mut previous = 0;
        let status = unsafe { wani_native_thread_resume(self.handle, &mut previous) };
        if status != 0 {
            return Err(status);
        }
        *suspended = false;
        Ok(previous)
    }
    fn wait(&self, timeout: Option<i64>) -> u32 {
        unsafe { wani_native_thread_wait(self.handle, timeout.is_some(), timeout.unwrap_or(0)) }
    }

    fn await_exit(&self) {
        assert_eq!(self.wait(None), 0);
    }

    fn exit_code(&self) -> core::result::Result<u32, u32> {
        match self.wait(Some(0)) {
            TIMEOUT => Ok(STILL_ACTIVE),
            0 => Ok(self.outcome.lock().code),
            status => Err(status),
        }
    }
}

impl Drop for Thread {
    fn drop(&mut self) {
        unsafe { wani_native_thread_close(self.id) };
    }
}

struct Registry {
    next_id: u32,
    closing: bool,
    unreaped: usize,
    threads: Vec<ThreadEntry>,
    detached_error: Option<wasmtime::Error>,
    last_code: Option<u32>,
}

struct ThreadEntry {
    id: u32,
    thread: Arc<Thread>,
    open: bool,
}

pub(crate) struct ThreadGroup {
    instance: InstancePre<Session>,
    registry: Lock<Registry>,
    space: AddressSpace,
    address_bits: u32,
    tls: Option<TlsLayout>,
    fuel: Arc<Fuel>,
    primary: Arc<Thread>,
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

// The guest primary must exit before the coordinator joins the other
// threads. The kernel abandons its owned mutants on that thread exit.
struct Primary<'a> {
    store: &'a mut Store<Session>,
    main: wasmtime::TypedFunc<(), i32>,
    result: Option<Result<u32>>,
}

unsafe extern "system" fn primary_entry(context: *mut c_void) -> u32 {
    let task = unsafe { &mut *context.cast::<Primary<'_>>() };
    let result = task.main.call(&mut *task.store, ()).map(|code| code as u32);
    let session = task.store.data();
    let group = session.threads.as_ref().unwrap();
    if let Some(code) = session.thread_exit_code {
        group.fuel.complete(1, task.store.get_fuel().unwrap());
        group.primary.outcome.lock().code = code;
    } else if let Ok(code) = &result {
        group.primary.outcome.lock().code = *code;
    }
    task.result = Some(result);
    0
}

impl ThreadGroup {
    pub(crate) fn run_primary(
        store: &mut Store<Session>,
        main: wasmtime::TypedFunc<(), i32>,
        instance: InstancePre<Session>,
        space: AddressSpace,
        address_bits: u32,
        tls: Option<TlsLayout>,
    ) -> Result<u32> {
        let mut task = Primary {
            store,
            main,
            result: None,
        };
        let mut handle = 0;
        // Start suspended so the group is ready before the first guest
        // call. Only the primary accesses task until the native join below.
        let context = core::ptr::addr_of_mut!(task).cast();
        let status = unsafe { wani_thread_create(1, primary_entry, context, true, &mut handle) };
        wasmtime::ensure!(status >= 0, "cannot create primary thread: {status:#x}");
        let fuel = task.store.data().fuel.clone().unwrap();
        let group = Arc::new(Self {
            instance,
            registry: Lock::new(Registry {
                next_id: 2,
                closing: false,
                unreaped: 0,
                threads: Vec::new(),
                detached_error: None,
                last_code: None,
            }),
            space,
            address_bits,
            tls,
            fuel,
            primary: Arc::new(Thread {
                id: 1,
                handle,
                outcome: Arc::new(Lock::new(ThreadExit {
                    code: STILL_ACTIVE,
                    error: None,
                })),
                suspended: Lock::new(false),
                cancelled: Arc::new(AtomicBool::new(false)),
                control: false,
            }),
        });
        task.store.data_mut().threads = Some(group.clone());
        let mut previous = 0;
        assert_eq!(
            unsafe { wani_native_thread_resume(handle, &mut previous) },
            0
        );
        group.primary.await_exit();
        task.result.unwrap()
    }

    fn spawn(
        self: &Arc<Self>,
        function: u32,
        argument: u64,
        fuel: u64,
        suspended: bool,
        fatal: bool,
        accounts: &mut Accounts,
    ) -> core::result::Result<u32, u32> {
        let mut registry = self.registry.lock();
        if registry.closing || !accounts.accepts_threads() {
            return Err(INVALID_PARAMETER);
        }
        if registry.unreaped >= THREAD_LIMIT || registry.next_id > MAX_THREAD_ID {
            return Err(QUOTA_EXCEEDED);
        }
        let id = registry.next_id;
        let mut bounds = StackBounds {
            base: 0,
            limit: 0,
            top: 0,
        };
        let tls_bytes = self
            .tls
            .as_ref()
            .map_or(0, |tls| tls.size + tls.alignment - 1);
        let status = unsafe {
            wani_thread_stack(
                self.space.vm(),
                STACK_BYTES + tls_bytes,
                &mut bounds.base,
                &mut bounds.limit,
                &mut bounds.top,
            )
        };
        if status < 0 {
            return Err(status as u32);
        }
        bounds.top -= tls_bytes;
        let outcome = Arc::new(Lock::new(ThreadExit {
            code: STILL_ACTIVE,
            error: None,
        }));
        let cancelled = Arc::new(AtomicBool::new(false));
        let task = Box::new(Task {
            group: self.clone(),
            outcome: outcome.clone(),
            stack: Stack {
                space: self.space,
                bounds,
            },
            id,
            function,
            argument,
            fuel,
            cancelled: cancelled.clone(),
            fatal,
        });
        let context = Box::into_raw(task);
        accounts.reserve(id, fuel);
        let mut handle = 0;
        let status =
            unsafe { wani_thread_create(id, thread_entry, context.cast(), suspended, &mut handle) };
        if status < 0 {
            accounts.remove(id);
            drop(unsafe { Box::from_raw(context) });
            return Err(status as u32);
        }
        registry.next_id += 1;
        registry.unreaped += 1;
        registry.threads.push(ThreadEntry {
            id,
            thread: Arc::new(Thread {
                id,
                handle,
                outcome,
                suspended: Lock::new(suspended),
                cancelled,
                control: fatal,
            }),
            open: true,
        });
        Ok(id)
    }

    fn find(&self, id: u32) -> Option<Arc<Thread>> {
        if id == 1 {
            return Some(self.primary.clone());
        }
        self.registry
            .lock()
            .threads
            .iter()
            .find(|entry| entry.id == id && entry.open)
            .map(|entry| entry.thread.clone())
    }

    fn close(&self, id: u32) -> u32 {
        if id == 1 {
            return 0;
        }
        let mut registry = self.registry.lock();
        let Some(entry) = registry
            .threads
            .iter_mut()
            .find(|entry| entry.id == id && entry.open)
        else {
            return INVALID_HANDLE;
        };
        entry.open = false;
        0
    }

    pub(crate) fn reclaim_finished(&self, accounts: &mut Accounts) -> u64 {
        let mut registry = self.registry.lock();
        let mut unused = 0;
        let mut index = 0;
        while index < registry.threads.len() {
            let entry = &registry.threads[index];
            if !entry.open && entry.thread.wait(Some(0)) == 0 {
                let entry = registry.threads.swap_remove(index);
                let mut outcome = entry.thread.outcome.lock();
                unused += accounts.reclaim(entry.id);
                accounts.remove(entry.id);
                if let Some(error) = outcome.error.take() {
                    registry.detached_error.get_or_insert(error);
                }
                registry.unreaped -= 1;
            } else {
                index += 1;
            }
        }
        unused
    }

    fn join(
        &self,
        id: u32,
        accounts: &mut Accounts,
    ) -> Result<core::result::Result<(u32, u64), u32>> {
        let Some(thread) = self.find(id) else {
            return Ok(Err(INVALID_HANDLE));
        };
        let mut registry = self.registry.lock();
        let Some(index) = registry
            .threads
            .iter()
            .position(|entry| entry.id == id && entry.open)
        else {
            return Ok(Err(INVALID_HANDLE));
        };
        registry.threads.swap_remove(index);
        registry.unreaped -= 1;
        let mut outcome = thread.outcome.lock();
        if let Some(error) = outcome.error.take() {
            return Err(error);
        }
        let unused = accounts.reclaim(id);
        accounts.remove(id);
        Ok(Ok((outcome.code, unused)))
    }

    pub(crate) fn has_live_threads(&self) -> bool {
        self.registry
            .lock()
            .threads
            .iter()
            .any(|entry| entry.thread.wait(Some(0)) == TIMEOUT)
    }

    pub(crate) fn finish(&self) -> Result<()> {
        unsafe { wani_control_stop() };
        let threads: Vec<_> = {
            let mut registry = self.registry.lock();
            registry.closing = true;
            registry
                .threads
                .iter()
                .map(|entry| entry.thread.clone())
                .collect()
        };
        for thread in threads {
            {
                let mut suspended = thread.suspended.lock();
                if *suspended {
                    thread.cancelled.store(true, Ordering::Release);
                    let mut previous = 0;
                    let status = unsafe { wani_native_thread_resume(thread.handle, &mut previous) };
                    wasmtime::ensure!(
                        status == 0,
                        "cannot stop suspended guest thread: {status:#x}"
                    );
                    *suspended = false;
                }
            }
            thread.await_exit();
        }
        let mut registry = self.registry.lock();
        let mut first_error = registry.detached_error.take();
        for entry in registry.threads.drain(..) {
            if let Some(error) = entry.thread.outcome.lock().error.take() {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    pub(crate) fn finish_primary(&self, code: u32) -> u32 {
        loop {
            let mut registry = self.registry.lock();
            let next = registry
                .threads
                .iter()
                .find(|entry| !entry.thread.control && entry.thread.wait(Some(0)) == TIMEOUT)
                .map(|entry| entry.thread.clone());
            if let Some(thread) = next {
                drop(registry);
                thread.await_exit();
            } else {
                registry.closing = true;
                return registry.last_code.unwrap_or(code);
            }
        }
    }
}

struct Task {
    group: Arc<ThreadGroup>,
    outcome: Arc<Lock<ThreadExit>>,
    stack: Stack,
    id: u32,
    function: u32,
    argument: u64,
    fuel: u64,
    cancelled: Arc<AtomicBool>,
    fatal: bool,
}

impl Task {
    fn run(&self) -> ThreadOutcome {
        if self.cancelled.load(Ordering::Acquire) {
            return Ok((0, self.fuel));
        }
        if self.group.fuel.stopping(self.id) {
            await_process_exit();
        }
        let group = &self.group;
        let mut store = crate::new_store(
            group.instance.module().engine(),
            group.space,
            self.id,
            self.fuel,
        )?;
        store.data_mut().fuel = Some(group.fuel.clone());
        group.fuel.install(&mut store);
        #[cfg(feature = "standard")]
        crate::memory::install_fault_handler(&mut store, group.instance.module(), group.space);
        let instance = group.instance.instantiate(&mut store)?;
        store.data_mut().threads = Some(group.clone());
        store.data_mut().stack = Some(self.stack.bounds);
        let stack = instance
            .get_global(&mut store, "__stack_pointer")
            .ok_or_else(|| wasmtime::format_err!("module did not export __stack_pointer"))?;
        let top = self.stack.bounds.top;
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
        let code = match store.data().thread_exit_code {
            Some(code) => code,
            None => result?,
        };
        Ok((code, store.get_fuel()?))
    }
}

unsafe extern "system" fn thread_entry(context: *mut c_void) -> u32 {
    let task = unsafe { Box::from_raw(context.cast::<Task>()) };
    let outcome = match task.run() {
        Ok((code, fuel)) => {
            task.group.fuel.complete(task.id, fuel);
            ThreadExit { code, error: None }
        }
        Err(error) => {
            if task.group.fuel.stopping(task.id) {
                await_process_exit();
            }
            let context = if task.fatal {
                "Control dispatcher"
            } else {
                "Guest thread"
            };
            fail_execution(&alloc::format!("{context} failed: {error:#}"));
        }
    };
    let code = outcome.code;
    *task.outcome.lock() = outcome;
    if !task.fatal {
        task.group.registry.lock().last_code = Some(code);
    }
    0
}

fn write_u32(space: AddressSpace, address: usize, value: u32) -> Result<()> {
    space.write(address, &value.to_le_bytes())
}

fn refund_fuel(caller: &mut Caller<'_, Session>, unused: u64) -> Result<()> {
    let fuel = caller.get_fuel()?;
    caller.set_fuel(fuel + unused)
}

#[derive(Clone, Copy)]
enum Output {
    Spawn,
    Join,
    ExitCode,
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
    let (operation, ty) = match name {
        "process_exit_prepare" => {
            linker.func_wrap(
                "wani_v6",
                name,
                |mut caller: Caller<'_, Session>| -> Result<u32> {
                    Fuel::publish(&caller)?;
                    let fuel = caller.data().fuel.clone().unwrap();
                    // Skip this preparation's epoch on the owner only. Subsequent
                    // external interrupts retain the ordinary one-epoch deadline.
                    caller.as_context_mut().set_epoch_deadline(2);
                    fuel.prepare_exit(caller.engine(), caller.data().thread_id, caller.get_fuel()?);
                    unsafe { wani_control_stop() };
                    caller.as_context_mut().set_epoch_deadline(1);
                    Ok(0)
                },
            )?;
            return Ok(true);
        }
        "thread_resume" => {
            let ty = FuncType::new(linker.engine(), [ValType::I32, pointer()], [ValType::I32]);
            linker.func_new("wani_v6", name, ty, move |caller, args, results| {
                Fuel::publish(&caller)?;
                #[cfg(feature = "standard")]
                let mut caller = caller;
                #[cfg(feature = "standard")]
                let _binding = crate::memory::bind_caller(space, &mut caller)?;
                let output = address(&args[1]) as usize;
                space.check_writable(output, 4)?;
                let id = args[0].unwrap_i32() as u32;
                let result = if id == caller.data().thread_id {
                    Ok(0)
                } else {
                    caller
                        .data()
                        .threads
                        .as_ref()
                        .and_then(|group| group.find(id))
                        .ok_or(INVALID_HANDLE)
                        .and_then(|thread| thread.resume())
                };
                let status = match result {
                    Ok(previous) => {
                        space.write(output, &previous.to_le_bytes())?;
                        0
                    }
                    Err(status) => status,
                };
                results[0] = Val::I32(status as i32);
                Ok(())
            })?;
            return Ok(true);
        }
        "event_start" => {
            let ty = FuncType::new(linker.engine(), [ValType::I32, pointer()], [ValType::I32]);
            linker.func_new("wani_v6", name, ty, move |mut caller, args, results| {
                Fuel::publish(&caller)?;
                #[cfg(feature = "standard")]
                let _binding = crate::memory::bind_caller(space, &mut caller)?;
                let output = address(&args[1]) as usize;
                space.check_writable(output, 4)?;
                let group = caller.data().threads.clone().ok_or_else(|| {
                    wasmtime::format_err!("control dispatcher requires guest threads")
                })?;
                let fuel = group.fuel.clone();
                let status = fuel.transfer(&mut caller, |accounts, _| {
                    Ok(match accounts.control {
                        None => INVALID_PARAMETER,
                        Some(fuel) => {
                            match group.spawn(
                                args[0].unwrap_i32() as u32,
                                0,
                                fuel,
                                false,
                                true,
                                accounts,
                            ) {
                                Ok(id) => {
                                    accounts.control = None;
                                    space.write(output, &id.to_le_bytes())?;
                                    0
                                }
                                Err(status) => status,
                            }
                        }
                    })
                })?;
                results[0] = Val::I32(status as i32);
                Ok(())
            })?;
            return Ok(true);
        }
        "thread_priority" => {
            let ty = FuncType::new(
                linker.engine(),
                [ValType::I32, ValType::I32, pointer()],
                [ValType::I32],
            );
            linker.func_new("wani_v6", name, ty, move |caller, args, results| {
                Fuel::publish(&caller)?;
                #[cfg(feature = "standard")]
                let mut caller = caller;
                #[cfg(feature = "standard")]
                let _binding = crate::memory::bind_caller(space, &mut caller)?;
                let output = address(&args[2]) as usize;
                space.check_writable(output, 4)?;
                let mode = args[1].unwrap_i32();
                let mut bytes = [0; 4];
                space.read(output, &mut bytes)?;
                let mut priority = i32::from_le_bytes(bytes);
                if !(0..=1).contains(&mode) || (mode == 1 && !(-2..=2).contains(&priority)) {
                    results[0] = Val::I32(INVALID_PARAMETER as i32);
                    return Ok(());
                }
                let id = args[0].unwrap_i32() as u32;
                let thread = caller
                    .data()
                    .threads
                    .as_ref()
                    .and_then(|group| group.find(id));
                let handle = if id == caller.data().thread_id {
                    Some(-2isize as usize)
                } else {
                    thread.as_ref().map(|thread| thread.handle)
                };
                let status = match handle {
                    Some(handle) => unsafe {
                        wani_native_thread_priority(handle, mode == 1, &mut priority)
                    },
                    None => INVALID_HANDLE,
                };
                if status == 0 {
                    space.write(output, &priority.to_le_bytes())?;
                }
                results[0] = Val::I32(status as i32);
                Ok(())
            })?;
            return Ok(true);
        }
        "thread_id" => {
            let ty = FuncType::new(linker.engine(), [pointer()], [ValType::I32]);
            linker.func_new("wani_v6", name, ty, move |caller, args, results| {
                Fuel::publish(&caller)?;
                #[cfg(feature = "standard")]
                let mut caller = caller;
                #[cfg(feature = "standard")]
                let _binding = crate::memory::bind_caller(space, &mut caller)?;
                write_u32(space, address(&args[0]) as usize, caller.data().thread_id)?;
                results[0] = Val::I32(0);
                Ok(())
            })?;
            return Ok(true);
        }
        "thread_stack_bounds" => {
            let ty = FuncType::new(linker.engine(), [pointer()], []);
            linker.func_new("wani_v6", name, ty, move |caller, args, _| {
                Fuel::publish(&caller)?;
                #[cfg(feature = "standard")]
                let mut caller = caller;
                #[cfg(feature = "standard")]
                let _binding = crate::memory::bind_caller(space, &mut caller)?;
                let mut bytes = [0; 24];
                if let Some(bounds) = caller.data().stack {
                    for (word, value) in
                        bytes
                            .chunks_exact_mut(8)
                            .zip([bounds.base, bounds.limit, bounds.top])
                    {
                        word.copy_from_slice(&(value as u64).to_le_bytes());
                    }
                }
                space.write(address(&args[0]) as usize, &bytes)
            })?;
            return Ok(true);
        }
        "thread_exit" => {
            linker.func_wrap(
                "wani_v6",
                name,
                |mut caller: Caller<'_, Session>, code: u32| -> Result<()> {
                    Fuel::publish(&caller)?;
                    caller.data_mut().thread_exit_code = Some(code);
                    Err(wasmtime::Trap::UnreachableCodeReached.into())
                },
            )?;
            return Ok(true);
        }
        "thread_wait" => {
            linker.func_wrap(
                "wani_v6",
                name,
                |mut caller: Caller<'_, Session>, id: u32, mode: u32, ticks: i64| -> Result<u32> {
                    Fuel::publish(&caller)?;
                    let timeout = match mode {
                        0 => None,
                        1 => Some(ticks),
                        _ => return Ok(INVALID_PARAMETER),
                    };
                    if id == caller.data().thread_id {
                        return Ok(INVALID_PARAMETER);
                    }
                    let Some(thread) = caller
                        .data()
                        .threads
                        .as_ref()
                        .and_then(|group| group.find(id))
                    else {
                        return Ok(INVALID_HANDLE);
                    };
                    let status = thread.wait(timeout);
                    if status == 0 {
                        let fuel = caller.data().fuel.clone().unwrap();
                        fuel.transfer(&mut caller, |accounts, caller| {
                            refund_fuel(caller, accounts.reclaim(id))
                        })?;
                    }
                    Ok(status)
                },
            )?;
            return Ok(true);
        }
        "thread_close" => {
            linker.func_wrap(
                "wani_v6",
                name,
                |mut caller: Caller<'_, Session>, id: u32| -> Result<u32> {
                    Fuel::publish(&caller)?;
                    let Some(group) = caller.data().threads.clone() else {
                        return Ok(INVALID_HANDLE);
                    };
                    group.fuel.transfer(&mut caller, |accounts, caller| {
                        let status = group.close(id);
                        refund_fuel(caller, group.reclaim_finished(accounts))?;
                        Ok(status)
                    })
                },
            )?;
            return Ok(true);
        }
        "thread_spawn" | "thread_spawn_suspended" => (
            Output::Spawn,
            FuncType::new(
                linker.engine(),
                [ValType::I32, pointer(), pointer()],
                [ValType::I32],
            ),
        ),
        "thread_join" | "thread_exit_code" => (
            if name == "thread_join" {
                Output::Join
            } else {
                Output::ExitCode
            },
            FuncType::new(linker.engine(), [ValType::I32, pointer()], [ValType::I32]),
        ),
        _ => return Ok(false),
    };
    let suspended = name == "thread_spawn_suspended";
    linker.func_new("wani_v6", name, ty, move |mut caller, args, results| {
        Fuel::publish(&caller)?;
        let id = args[0].unwrap_i32() as u32;
        let output = address(args.last().unwrap()) as usize;
        let status = if let Some(group) = caller.data().threads.clone() {
            // Validate the output before creating or reaping a thread.
            space.check_writable(output, 4)?;
            if matches!(operation, Output::Join) && id != caller.data().thread_id {
                if let Some(thread) = group.find(id) {
                    thread.await_exit();
                }
            }
            let result = group.fuel.transfer(&mut caller, |accounts, caller| {
                Ok(match operation {
                    Output::Spawn => {
                        refund_fuel(caller, group.reclaim_finished(accounts))?;
                        let fuel = caller.get_fuel()?;
                        let child_fuel = fuel / 2;
                        let result = group.spawn(
                            id,
                            address(&args[1]),
                            child_fuel,
                            suspended,
                            false,
                            accounts,
                        );
                        if result.is_ok() {
                            caller.set_fuel(fuel - child_fuel)?;
                        }
                        result
                    }
                    Output::Join if id == caller.data().thread_id => Err(INVALID_PARAMETER),
                    Output::Join => match group.join(id, accounts)? {
                        Ok((code, unused)) => {
                            refund_fuel(caller, unused)?;
                            Ok(code)
                        }
                        Err(status) => Err(status),
                    },
                    Output::ExitCode => group
                        .find(id)
                        .ok_or(INVALID_HANDLE)
                        .and_then(|thread| thread.exit_code()),
                })
            })?;
            match result {
                Ok(value) => {
                    write_u32(space, output, value)?;
                    0
                }
                Err(status) => status,
            }
        } else {
            INVALID_PARAMETER
        };
        results[0] = Val::I32(status as i32);
        Ok(())
    })?;
    Ok(true)
}
