// SPDX-License-Identifier: Apache-2.0
//! Load broker-compiled instruction modules into the application's memory/table.
use alloc::vec;
use core::slice;
use wasmtime::{
    Caller, Extern, ExternType, Global, GlobalType, Linker, Module, Mutability, Ref, Val, ValType,
};

use crate::Session;

unsafe extern "C" {
    fn wani_translation_compile(
        request: *const u8,
        bytes: usize,
        address_bits: u32,
        output_bytes: *mut usize,
    ) -> *mut u8;
    fn wani_translation_free(allocation: *mut u8);
}

struct Buffer(*mut u8);
impl Drop for Buffer {
    fn drop(&mut self) {
        unsafe { wani_translation_free(self.0) };
    }
}

fn unsigned(bytes: &[u8], offset: &mut usize) -> wasmtime::Result<u64> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let byte = *bytes
            .get(*offset)
            .ok_or_else(|| wasmtime::format_err!("truncated dynamic code header"))?;
        *offset += 1;
        wasmtime::ensure!(shift != 63 || byte <= 1, "dynamic code integer overflow");
        value |= u64::from(byte & 127) << shift;
        if byte < 128 {
            return Ok(value);
        }
    }
    wasmtime::bail!("invalid dynamic code integer")
}

fn layout(bytes: &[u8]) -> wasmtime::Result<[u64; 4]> {
    wasmtime::ensure!(
        bytes.starts_with(b"\0asm\x01\0\0\0"),
        "invalid dynamic Wasm module"
    );
    let mut position = 8;
    while position < bytes.len() {
        let kind = bytes[position];
        position += 1;
        let size = usize::try_from(unsigned(bytes, &mut position)?)?;
        let end = position
            .checked_add(size)
            .filter(|end| *end <= bytes.len())
            .ok_or_else(|| wasmtime::format_err!("invalid dynamic section size"))?;
        if kind == 0 {
            let length = usize::try_from(unsigned(bytes, &mut position)?)?;
            let name_end = position
                .checked_add(length)
                .filter(|name_end| *name_end <= end)
                .ok_or_else(|| wasmtime::format_err!("invalid dynamic section name"))?;
            let name = &bytes[position..name_end];
            position = name_end;
            if name == b"dylink.0" {
                while position < end {
                    let kind = bytes[position];
                    position += 1;
                    let length = usize::try_from(unsigned(bytes, &mut position)?)?;
                    let next = position
                        .checked_add(length)
                        .filter(|next| *next <= end)
                        .ok_or_else(|| wasmtime::format_err!("invalid dynamic subsection"))?;
                    if kind == 1 {
                        let mut result = [0; 4];
                        for value in &mut result {
                            *value = unsigned(bytes, &mut position)?;
                        }
                        wasmtime::ensure!(position == next, "invalid dynamic allocation header");
                        return Ok(result);
                    }
                    position = next;
                }
            }
        }
        position = end;
    }
    wasmtime::bail!("code module has no dynamic allocation requirements")
}

fn pointer(value: &Val) -> wasmtime::Result<u64> {
    match value {
        Val::I32(value) => Ok(*value as u32 as u64),
        Val::I64(value) => Ok(*value as u64),
        _ => wasmtime::bail!("translation ABI requires integer addresses"),
    }
}

fn call_entry(
    caller: &mut Caller<'_, Session>,
    function: wasmtime::Func,
    context: Val,
    address: u64,
) -> wasmtime::Result<i32> {
    let mut result = [Val::I32(0)];
    function.call(caller, &[context, Val::I64(address as i64)], &mut result)?;
    Ok(result[0].unwrap_i32())
}

// No borrow of Session may span a Wasm call. A callback can register more
// variants while the current call is active. Only try the original candidates.
fn registered(
    caller: &mut Caller<'_, Session>,
    context: Val,
    address: u64,
) -> wasmtime::Result<i32> {
    let count = caller
        .data()
        .translated
        .get(&address)
        .map_or(0, vec::Vec::len);
    for index in (0..count).rev() {
        let function = caller.data().translated[&address][index];
        let status = call_entry(caller, function, context.clone(), address)?;
        if status != 1 {
            return Ok(status);
        }
    }
    Ok(1)
}

pub(super) fn link(
    linker: &mut Linker<Session>,
    name: &str,
    ty: ExternType,
    address_bits: u32,
    space: crate::memory::AddressSpace,
    find_import: Option<crate::ImportLookup>,
) -> wasmtime::Result<bool> {
    if name == "try_registered" {
        let ExternType::Func(ty) = ty else {
            wasmtime::bail!("try_registered import must be a function")
        };
        let mut args = ty.params();
        wasmtime::ensure!(
            matches!(
                (address_bits, args.next()),
                (32, Some(ValType::I32)) | (64, Some(ValType::I64))
            ) && matches!(args.next(), Some(ValType::I64))
                && args.next().is_none()
                && matches!(
                    ty.results().collect::<vec::Vec<_>>().as_slice(),
                    [ValType::I32]
                ),
            "invalid registered entry signature"
        );
        drop(args);
        linker.func_new("wani_v6", name, ty, |mut caller, params, results| {
            crate::fuel::Fuel::publish(&caller)?;
            results[0] = Val::I32(registered(
                &mut caller,
                params[0].clone(),
                pointer(&params[1])?,
            )?);
            Ok(())
        })?;
        return Ok(true);
    }
    if name != "translate" {
        return Ok(false);
    }
    let ExternType::Func(ty) = ty else {
        wasmtime::bail!("translate import must be a function")
    };
    linker.func_new(
        "wani_v6",
        "translate",
        ty,
        move |mut caller, params, results| {
            crate::fuel::Fuel::publish(&caller)?;
            wasmtime::ensure!(
                params.len() == 3 && results.len() == 1,
                "invalid translation import signature"
            );
            pointer(&params[0])?;
            let request = usize::try_from(pointer(&params[1])?)?;
            let bytes = usize::try_from(pointer(&params[2])?)?;
            wasmtime::ensure!(
                bytes > 0 && bytes <= 32768,
                "translation request exceeds the protocol limit"
            );
            let memory = caller
                .get_export("memory")
                .ok_or_else(|| wasmtime::format_err!("application has no exported memory"))?;
            let mut input = vec![0; bytes];
            #[cfg(feature = "native")]
            wasmtime::WaniAddressSpace::read(&space, request, &mut input)?;
            #[cfg(feature = "standard")]
            match &memory {
                Extern::Memory(memory) => memory.read(&caller, request, &mut input)?,
                Extern::SharedMemory(memory) => {
                    let end = request
                        .checked_add(bytes)
                        .filter(|end| *end <= memory.data_size())
                        .ok_or_else(|| {
                            wasmtime::format_err!("translation request is outside linear memory")
                        })?;
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            memory.data()[request..end].as_ptr().cast::<u8>(),
                            input.as_mut_ptr(),
                            bytes,
                        )
                    };
                }
                _ => wasmtime::bail!("invalid application memory export"),
            }
            #[cfg(feature = "standard")]
            let _ = space;
            // The guest request contains its PC as a decimal JSON field. Avoid a
            // JSON parser in the worker: the module exposes the current PC directly.
            let pc = caller
                .get_export("w32w_current_pc")
                .and_then(Extern::into_func)
                .ok_or_else(|| {
                    wasmtime::format_err!("application has no translation PC accessor")
                })?;
            let mut output = [Val::I64(0)];
            pc.call(&mut caller, &[params[0].clone()], &mut output)?;
            let address = output[0].unwrap_i64() as u64;
            // Legacy applications may import translate alone.
            let status = registered(&mut caller, params[0].clone(), address)?;
            if status != 1 {
                results[0] = Val::I32(status);
                return Ok(());
            }
            let mut length = 0;
            let buffer = Buffer(unsafe {
                wani_translation_compile(input.as_ptr(), input.len(), address_bits, &mut length)
            });
            wasmtime::ensure!(
                !buffer.0.is_null() && length >= 8,
                "broker host translation failed"
            );
            let package = unsafe { slice::from_raw_parts(buffer.0, length) };
            let source_size =
                usize::try_from(u64::from_le_bytes(package[..8].try_into().unwrap()))?;
            wasmtime::ensure!(
                source_size > 0 && source_size < package.len() - 8,
                "invalid translated module package"
            );
            let [data_size, data_shift, table_size, table_shift] =
                layout(&package[8..8 + source_size])?;
            wasmtime::ensure!(
                data_shift <= 20 && table_shift <= 16,
                "unsupported code-module alignment"
            );
            let module =
                unsafe { Module::deserialize(caller.engine(), &package[8 + source_size..])? };
            let reserve = caller
                .get_export("w32w_reserve")
                .and_then(Extern::into_func)
                .ok_or_else(|| wasmtime::format_err!("application has no code data allocator"))?;
            let mut base = [if address_bits == 64 {
                Val::I64(0)
            } else {
                Val::I32(0)
            }];
            let words = if address_bits == 64 {
                [
                    Val::I64(data_size.max(1) as i64),
                    Val::I64(1i64 << data_shift),
                ]
            } else {
                [
                    Val::I32(i32::try_from(data_size.max(1))?),
                    Val::I32(1i32 << data_shift),
                ]
            };
            reserve.call(&mut caller, &words, &mut base)?;
            wasmtime::ensure!(
                pointer(&base[0])? != 0,
                "application code data allocation failed"
            );
            let table = caller
                .get_export("__indirect_function_table")
                .and_then(Extern::into_table)
                .ok_or_else(|| wasmtime::format_err!("application has no shared code table"))?;
            let alignment = 1u64 << table_shift;
            let table_base = table.size(&caller).div_ceil(alignment) * alignment;
            let additional = table_base
                .checked_add(table_size)
                .and_then(|end| end.checked_sub(table.size(&caller)))
                .ok_or_else(|| wasmtime::format_err!("code table size overflow"))?;
            table.grow(&mut caller, additional, Ref::Func(None))?;
            let mut imports = crate::link_imports(
                &caller,
                caller.engine(),
                &module,
                address_bits,
                space,
                find_import,
                true,
                #[cfg(feature = "standard")]
                None,
            )?;
            imports.define(&caller, "wani_v6", "memory", memory)?;
            imports.define(&caller, "env", "__indirect_function_table", table)?;
            let width = if address_bits == 64 {
                ValType::I64
            } else {
                ValType::I32
            };
            let data = Global::new(
                &mut caller,
                GlobalType::new(width.clone(), Mutability::Const),
                base[0].clone(),
            )?;
            let table_offset = if address_bits == 64 {
                Val::I64(table_base as i64)
            } else {
                Val::I32(u32::try_from(table_base)? as i32)
            };
            let table_offset = Global::new(
                &mut caller,
                GlobalType::new(width, Mutability::Const),
                table_offset,
            )?;
            imports.define(&caller, "env", "__memory_base", data)?;
            imports.define(&caller, "env", "__table_base", table_offset)?;
            let stack = caller
                .get_export("__stack_pointer")
                .ok_or_else(|| wasmtime::format_err!("application has no Wasm stack pointer"))?;
            imports.define(&caller, "env", "__stack_pointer", stack)?;
            let instance = imports.instantiate(&mut caller, &module)?;
            let expected = caller
                .get_export("w32w_application_abi")
                .and_then(Extern::into_func)
                .ok_or_else(|| wasmtime::format_err!("application omits its code ABI"))?;
            let mut abi = [Val::I64(0)];
            expected.call(&mut caller, &[], &mut abi)?;
            let wanted = abi[0].unwrap_i64();
            let actual = instance
                .get_typed_func::<(), i64>(&mut caller, "w32w_code_abi")?
                .call(&mut caller, ())?;
            wasmtime::ensure!(actual == wanted, "code-module ABI mismatch");
            for initializer in ["__wasm_apply_data_relocs", "__wasm_call_ctors"] {
                if let Some(function) = instance.get_func(&mut caller, initializer) {
                    function.call(&mut caller, &[], &mut [])?;
                }
            }
            let function = instance
                .get_func(&mut caller, "w32w_code_enter")
                .ok_or_else(|| wasmtime::format_err!("code module omits its entry"))?;
            let count = instance
                .get_typed_func::<(), i32>(&mut caller, "w32w_code_count")?
                .call(&mut caller, ())?;
            wasmtime::ensure!((1..=16).contains(&count), "invalid code-module entry count");
            let entry_address =
                instance.get_typed_func::<i32, i64>(&mut caller, "w32w_code_address")?;
            // Publish only after relocations and the ABI check. Slots are
            // append-only and belong to this Store, like translated entries.
            let publish = caller
                .get_export("w32w_register_slot")
                .and_then(Extern::into_func);
            let slot = if publish.is_some() {
                let slot = table
                    .grow(&mut caller, 1, Ref::Func(Some(function)))
                    .unwrap_or(0);
                i32::try_from(slot)?
            } else {
                0
            };
            for index in 0..count {
                let pc = entry_address.call(&mut caller, index)? as u64;
                if let Some(register) = publish {
                    register.call(
                        &mut caller,
                        &[params[0].clone(), Val::I64(pc as i64), Val::I32(slot)],
                        &mut [],
                    )?;
                }
                caller
                    .data_mut()
                    .translated
                    .entry(pc)
                    .or_default()
                    .push(function);
            }
            let status = call_entry(&mut caller, function, params[0].clone(), address)?;
            wasmtime::ensure!(
                status != 1,
                "new code failed its instruction validity guard"
            );
            results[0] = Val::I32(status);
            Ok(())
        },
    )?;
    Ok(true)
}
