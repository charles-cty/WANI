// SPDX-License-Identifier: Apache-2.0
use crate::Session;
use alloc::{boxed::Box, string::String};
use core::ffi::c_void;
use wasmtime::{
    Caller, Extern, LinearMemory, MemoryCreator, MemoryType, Result, SharedMemory, Trap,
};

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
    fn wani_vm_read(vm: *mut c_void, address: usize, output: *mut u8, bytes: usize) -> i32;
    fn wani_standard_memory_reserve(capacity: usize) -> *mut u8;
    fn wani_standard_memory_grow(base: *mut u8, old: usize, size: usize) -> bool;
    fn wani_standard_memory_release(base: *mut u8, capacity: usize);
    fn wani_standard_section_fault(
        vm: *mut c_void,
        start: usize,
        end: usize,
        exception: *mut c_void,
    ) -> bool;
}

pub(crate) fn install_fault_handler(
    store: &mut wasmtime::Store<Session>,
    module: &wasmtime::Module,
    space: AddressSpace,
) {
    use wasmtime::windows::StoreExt;
    let start = module.text().as_ptr() as usize;
    let end = start + module.text().len();
    // The callback only terminates execution for a Wasm store into an active
    // read-only section. All other native faults keep their normal handling.
    unsafe {
        store.set_signal_handler(move |exception| {
            wani_standard_section_fault(space.vm(), start, end, exception.cast())
        });
    }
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

    pub(crate) fn read(&self, address: usize, output: &mut [u8]) -> Result<()> {
        wasmtime::ensure!(
            unsafe { wani_vm_read(self.vm(), address, output.as_mut_ptr(), output.len()) } >= 0,
            Trap::MemoryOutOfBounds
        );
        Ok(())
    }
}

pub fn split_artifact(artifact: &[u8]) -> Result<(&[u8], &[u8])> {
    wasmtime::ensure!(artifact.len() >= 4, "invalid standard memory artifact");
    let length = u32::from_le_bytes(artifact[..4].try_into().unwrap()) as usize;
    wasmtime::ensure!(
        length <= artifact.len() - 4,
        "invalid backing artifact length"
    );
    Ok((&artifact[4..4 + length], &artifact[4 + length..]))
}

struct LinearWindow {
    base: usize,
    size: usize,
    capacity: usize,
    limit: usize,
}

impl Drop for LinearWindow {
    fn drop(&mut self) {
        unsafe { wani_standard_memory_release(self.as_ptr(), self.capacity) }
    }
}

unsafe impl LinearMemory for LinearWindow {
    fn byte_size(&self) -> usize {
        self.size
    }
    fn byte_capacity(&self) -> usize {
        self.capacity
    }
    fn as_ptr(&self) -> *mut u8 {
        core::ptr::with_exposed_provenance_mut(self.base)
    }
    fn grow_to(&mut self, size: usize) -> Result<()> {
        wasmtime::ensure!(
            size >= self.size && size <= self.limit,
            "linear memory quota exceeded"
        );
        wasmtime::ensure!(
            unsafe { wani_standard_memory_grow(self.as_ptr(), self.size, size) },
            "cannot commit linear memory"
        );
        self.size = size;
        Ok(())
    }
}

unsafe impl MemoryCreator for AddressSpace {
    fn new_memory(
        &self,
        _: MemoryType,
        minimum: usize,
        maximum: Option<usize>,
        _: Option<usize>,
        guard: usize,
    ) -> Result<Box<dyn LinearMemory>, String> {
        if minimum > self.logical_limit || guard != 0 {
            return Err("invalid standard memory allocation".into());
        }
        let capacity = maximum.unwrap_or(self.logical_limit);
        let base = unsafe { wani_standard_memory_reserve(capacity) };
        if base.is_null() {
            return Err("cannot reserve standard memory".into());
        }
        let mut window = LinearWindow {
            base: base.expose_provenance(),
            size: 0,
            capacity,
            limit: capacity.min(self.logical_limit),
        };
        window
            .grow_to(minimum)
            .map_err(|error| alloc::format!("{error:#}"))?;
        Ok(Box::new(window))
    }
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
