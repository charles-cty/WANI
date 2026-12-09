// SPDX-License-Identifier: Apache-2.0
use alloc::{boxed::Box, string::String};
use core::ffi::c_void;
use wasmtime::{
    LinearMemory, MemoryCreator, MemoryType, Result, Trap, WANI_LINEAR_BASE, WaitResult,
    WaniAddressSpace,
};

unsafe extern "C" {
    fn wani_vm_reserve_linear(vm: *mut c_void, address: usize, bytes: usize) -> i32;
    fn wani_vm_commit(vm: *mut c_void, address: usize, bytes: usize) -> i32;
    fn wani_vm_release(vm: *mut c_void, address: usize);
    fn wani_vm_read(vm: *mut c_void, address: usize, output: *mut u8, bytes: usize) -> i32;
    fn wani_vm_write(vm: *mut c_void, address: usize, input: *const u8, bytes: usize) -> i32;
    fn wani_vm_copy(vm: *mut c_void, destination: usize, source: usize, bytes: usize) -> i32;
    fn wani_vm_fill(vm: *mut c_void, destination: usize, value: u8, bytes: usize) -> i32;
    fn wani_vm_can_read(vm: *mut c_void, address: usize, bytes: usize) -> bool;
    fn wani_vm_can_write(vm: *mut c_void, address: usize, bytes: usize) -> bool;
    fn wani_vm_wait(
        vm: *mut c_void,
        address: usize,
        expected: u64,
        bytes: u32,
        timeout_ns: i64,
        outcome: *mut u32,
    ) -> i32;
    fn wani_vm_notify(vm: *mut c_void, address: usize, count: u32, woken: *mut u32) -> i32;
}

// The native caller owns the synchronized VM until the store and engine drop.
#[derive(Clone, Copy)]
pub struct AddressSpace {
    vm: usize,
    pub logical_limit: usize,
}

impl AddressSpace {
    pub fn new(vm: *mut c_void, budget: usize) -> Result<Self> {
        let backing = budget / WANI_LINEAR_BASE * WANI_LINEAR_BASE;
        let logical_limit = backing
            .checked_add(WANI_LINEAR_BASE)
            .ok_or_else(|| wasmtime::format_err!("WANI memory limit exceeds address space"))?;
        Ok(Self {
            vm: vm.expose_provenance(),
            logical_limit,
        })
    }

    pub(crate) fn vm(&self) -> *mut c_void {
        core::ptr::with_exposed_provenance_mut(self.vm)
    }

    pub(crate) fn write(&self, address: usize, input: &[u8]) -> Result<()> {
        WaniAddressSpace::write(self, address, input)
    }

    pub(crate) fn read(&self, address: usize, output: &mut [u8]) -> Result<()> {
        WaniAddressSpace::read(self, address, output)
    }

    pub(crate) fn check_writable(&self, address: usize, bytes: usize) -> Result<()> {
        if !unsafe { wani_vm_can_write(self.vm(), address, bytes) } {
            return Err(Trap::MemoryOutOfBounds.into());
        }
        Ok(())
    }
}

struct LinearWindow {
    space: AddressSpace,
    size: usize,
    capacity: usize,
}

impl Drop for LinearWindow {
    fn drop(&mut self) {
        if self.capacity > WANI_LINEAR_BASE {
            unsafe { wani_vm_release(self.space.vm(), WANI_LINEAR_BASE) };
        }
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
        core::ptr::with_exposed_provenance_mut(WANI_LINEAR_BASE)
    }

    fn grow_to(&mut self, new_size: usize) -> Result<()> {
        if new_size == self.size {
            return Ok(());
        }
        wasmtime::ensure!(
            new_size > self.size && new_size <= self.capacity,
            "Invalid WANI memory growth"
        );
        let status = unsafe { wani_vm_commit(self.space.vm(), self.size, new_size - self.size) };
        wasmtime::ensure!(
            status >= 0,
            "Cannot commit WANI linear memory (NTSTATUS {:#x})",
            status as u32
        );
        self.size = new_size;
        Ok(())
    }
}

unsafe impl MemoryCreator for AddressSpace {
    fn new_memory(
        &self,
        ty: MemoryType,
        minimum: usize,
        maximum: Option<usize>,
        _: Option<usize>,
        _: usize,
    ) -> Result<Box<dyn LinearMemory>, String> {
        let limit = if ty.is_64() {
            self.logical_limit
        } else {
            self.logical_limit.min(1usize << 32)
        };
        let capacity = maximum.map_or(limit, |maximum| maximum.min(limit));
        if minimum < WANI_LINEAR_BASE || minimum > capacity {
            return Err("Invalid WANI linear memory size".into());
        }
        if capacity > WANI_LINEAR_BASE {
            let status = unsafe {
                wani_vm_reserve_linear(self.vm(), WANI_LINEAR_BASE, capacity - WANI_LINEAR_BASE)
            };
            if status < 0 {
                return Err(alloc::format!(
                    "Cannot reserve WANI linear memory (NTSTATUS {:#x})",
                    status as u32
                ));
            }
        }
        let mut window = LinearWindow {
            space: *self,
            size: WANI_LINEAR_BASE,
            capacity,
        };
        window
            .grow_to(minimum)
            .map_err(|error| alloc::format!("{error:#}"))?;
        Ok(Box::new(window))
    }
}

fn check_access(status: i32) -> Result<()> {
    match status as u32 {
        0 => Ok(()),
        0xc0000017 => Err(wasmtime::format_err!("Cannot allocate a guest copy buffer")),
        _ => Err(Trap::MemoryOutOfBounds.into()),
    }
}

fn check_atomic_status(status: i32) -> Result<(), Trap> {
    match status as u32 {
        0 => Ok(()),
        0xc000000d => Err(Trap::HeapMisaligned),
        _ => Err(Trap::MemoryOutOfBounds),
    }
}

unsafe impl WaniAddressSpace for AddressSpace {
    fn read(&self, address: usize, output: &mut [u8]) -> Result<()> {
        check_access(unsafe { wani_vm_read(self.vm(), address, output.as_mut_ptr(), output.len()) })
    }

    fn write(&self, address: usize, input: &[u8]) -> Result<()> {
        check_access(unsafe { wani_vm_write(self.vm(), address, input.as_ptr(), input.len()) })
    }

    fn copy(&self, destination: usize, source: usize, bytes: usize) -> Result<()> {
        check_access(unsafe { wani_vm_copy(self.vm(), destination, source, bytes) })
    }

    fn fill(&self, destination: usize, value: u8, bytes: usize) -> Result<()> {
        check_access(unsafe { wani_vm_fill(self.vm(), destination, value, bytes) })
    }

    fn check_atomic_access(&self, address: usize, bytes: u32) -> Result<(), Trap> {
        let bytes = bytes as usize;
        if !address.is_multiple_of(bytes) {
            return Err(Trap::HeapMisaligned);
        }
        if !unsafe { wani_vm_can_read(self.vm(), address, bytes) } {
            return Err(Trap::MemoryOutOfBounds);
        }
        Ok(())
    }

    fn atomic_wait(
        &self,
        address: usize,
        expected: u64,
        bytes: u32,
        timeout_ns: i64,
    ) -> Result<WaitResult, Trap> {
        let mut outcome = 0;
        check_atomic_status(unsafe {
            wani_vm_wait(
                self.vm(),
                address,
                expected,
                bytes,
                timeout_ns,
                &mut outcome,
            )
        })?;
        Ok(match outcome {
            0 => WaitResult::Ok,
            1 => WaitResult::Mismatch,
            2 => WaitResult::TimedOut,
            _ => unreachable!(),
        })
    }

    fn atomic_notify(&self, address: usize, count: u32) -> Result<u32, Trap> {
        let mut woken = 0;
        check_atomic_status(unsafe { wani_vm_notify(self.vm(), address, count, &mut woken) })?;
        Ok(woken)
    }
}
