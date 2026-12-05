// SPDX-License-Identifier: Apache-2.0
use crate::Session;
use alloc::boxed::Box;
use core::ffi::c_void;
use wasmtime::{Caller, Extern, MemoryType, Result, SharedMemory, Trap};

type Access =
    unsafe extern "C" fn(*mut c_void, usize, *mut *mut u8, *mut usize, *mut usize) -> bool;
type Release = unsafe extern "C" fn(*mut c_void);

unsafe extern "C" {
    fn wani_linear_attach(
        vm: *mut c_void,
        context: *mut c_void,
        access: Option<Access>,
        release: Option<Release>,
    );
    fn wani_vm_can_write(vm: *mut c_void, address: usize, bytes: usize) -> bool;
    fn wani_vm_write(vm: *mut c_void, address: usize, input: *const u8, bytes: usize) -> i32;
}

#[derive(Clone, Copy)]
pub struct AddressSpace {
    vm: usize,
    pub logical_limit: usize,
    pub imported_shared: bool,
}

impl AddressSpace {
    pub fn new(vm: *mut c_void, budget: usize) -> Result<Self> {
        Ok(Self {
            vm: vm.expose_provenance(),
            logical_limit: budget / 65536 * 65536,
            imported_shared: false,
        })
    }

    pub(crate) fn vm(&self) -> *mut c_void {
        core::ptr::with_exposed_provenance_mut(self.vm)
    }

    pub(crate) fn check_writable(&self, address: usize, bytes: usize) -> Result<()> {
        wasmtime::ensure!(
            unsafe { wani_vm_can_write(self.vm(), address, bytes) },
            Trap::MemoryOutOfBounds
        );
        Ok(())
    }

    pub(crate) fn write(&self, address: usize, bytes: &[u8]) -> Result<()> {
        wasmtime::ensure!(
            unsafe { wani_vm_write(self.vm(), address, bytes.as_ptr(), bytes.len()) } >= 0,
            Trap::MemoryOutOfBounds
        );
        Ok(())
    }
}

pub fn shared_type(ty: MemoryType, limit: usize) -> Result<MemoryType> {
    let maximum = ty.maximum().unwrap().min((limit / 65536) as u64);
    wasmtime::ensure!(
        ty.minimum() <= maximum,
        "shared memory exceeds the session limit"
    );
    Ok(MemoryType::shared(ty.minimum() as u32, maximum as u32))
}

unsafe extern "C" fn shared_access(
    context: *mut c_void,
    additional: usize,
    base: *mut *mut u8,
    size: *mut usize,
    previous: *mut usize,
) -> bool {
    let memory = unsafe { &*context.cast::<SharedMemory>() };
    let growth = if additional == 0 {
        Ok(memory.size())
    } else {
        memory.grow((additional / 65536) as u64)
    };
    unsafe {
        base.write(memory.data().as_ptr().cast_mut().cast());
        size.write(memory.data_size());
        if let Ok(pages) = growth {
            previous.write(pages as usize * 65536);
        }
    }
    growth.is_ok()
}

unsafe extern "C" fn release_shared(context: *mut c_void) {
    drop(unsafe { Box::from_raw(context.cast::<SharedMemory>()) });
}

pub fn attach_shared(space: AddressSpace, memory: SharedMemory) {
    let context = Box::into_raw(Box::new(memory)).cast();
    unsafe {
        wani_linear_attach(
            space.vm(),
            context,
            Some(shared_access),
            Some(release_shared),
        )
    };
}

unsafe extern "C" fn caller_access(
    context: *mut c_void,
    additional: usize,
    base: *mut *mut u8,
    size: *mut usize,
    previous: *mut usize,
) -> bool {
    // The binding exists only during this synchronous host call. An unshared
    // memory cannot be used by a secondary WANI thread.
    let caller = unsafe { &mut *context.cast::<Caller<'_, Session>>() };
    let export = caller.get_export("memory").unwrap();
    if let Extern::SharedMemory(memory) = export {
        return unsafe {
            shared_access(
                (&memory as *const SharedMemory).cast_mut().cast(),
                additional,
                base,
                size,
                previous,
            )
        };
    }
    let memory = export.into_memory().unwrap();
    let growth = if additional == 0 {
        Ok(memory.size(&*caller))
    } else {
        memory.grow(&mut *caller, (additional / 65536) as u64)
    };
    unsafe {
        base.write(memory.data_ptr(&*caller));
        size.write(memory.data_size(&*caller));
        if let Ok(pages) = growth {
            previous.write(pages as usize * 65536);
        }
    }
    growth.is_ok()
}

pub struct CallerBinding(Option<AddressSpace>);

impl Drop for CallerBinding {
    fn drop(&mut self) {
        if let Some(space) = self.0 {
            unsafe { wani_linear_attach(space.vm(), core::ptr::null_mut(), None, None) };
        }
    }
}

pub fn bind_caller(space: AddressSpace, caller: &mut Caller<'_, Session>) -> Result<CallerBinding> {
    match caller.get_export("memory") {
        Some(Extern::SharedMemory(_)) if space.imported_shared => Ok(CallerBinding(None)),
        Some(Extern::Memory(_)) | Some(Extern::SharedMemory(_)) => {
            unsafe {
                wani_linear_attach(
                    space.vm(),
                    (caller as *mut Caller<'_, Session>).cast(),
                    Some(caller_access),
                    None,
                )
            };
            Ok(CallerBinding(Some(space)))
        }
        _ => wasmtime::bail!("module must export its memory as memory"),
    }
}
