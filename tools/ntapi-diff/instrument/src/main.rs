// SPDX-License-Identifier: Apache-2.0
use std::{collections::BTreeMap, env, error::Error, fs};
use wasm_encoder::{
    CodeSection, Function, FunctionSection, Instruction, Module, ValType,
    reencode::{self, Reencode},
};
use wasmparser::{FuncType, KnownCustom, Name, Parser, Payload, TypeRef, Validator};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Debug)]
struct Wrapper {
    index: u32,
    type_index: u32,
    parameters: u32,
    event: Event,
}

#[derive(Debug)]
enum Event {
    Main,
    Nt(u32),
}

#[derive(Default)]
struct Instrumentation {
    types: Vec<FuncType>,
    functions: Vec<u32>,
    imported: u32,
    names: BTreeMap<String, u32>,
    exports: BTreeMap<String, u32>,
    wrappers: BTreeMap<u32, Wrapper>,
    emit: u32,
    enter: u32,
    leave: u32,
}

impl Instrumentation {
    fn read(input: &[u8]) -> Result<Self> {
        let mut plan = Self::default();
        for section in Parser::new(0).parse_all(input) {
            match section? {
                Payload::TypeSection(reader) => {
                    for signature in reader.into_iter_err_on_gc_types() {
                        plan.types.push(signature?);
                    }
                }
                Payload::ImportSection(reader) => {
                    for import in reader.into_imports() {
                        if matches!(import?.ty, TypeRef::Func(_) | TypeRef::FuncExact(_)) {
                            plan.imported += 1;
                        }
                    }
                }
                Payload::FunctionSection(reader) => {
                    for ty in reader {
                        plan.functions.push(ty?);
                    }
                }
                Payload::ExportSection(reader) => {
                    for export in reader {
                        let export = export?;
                        if export.kind == wasmparser::ExternalKind::Func {
                            plan.exports.insert(export.name.to_owned(), export.index);
                        }
                    }
                }
                Payload::CustomSection(section) => {
                    if let KnownCustom::Name(reader) = section.as_known() {
                        for subsection in reader {
                            if let Name::Function(entries) = subsection? {
                                for entry in entries {
                                    let entry = entry?;
                                    plan.names.insert(entry.name.to_owned(), entry.index);
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(plan)
    }

    fn signature(&self, index: u32) -> Result<(u32, &FuncType)> {
        let local = index
            .checked_sub(self.imported)
            .ok_or("expected a defined function")?;
        let ty = *self
            .functions
            .get(local as usize)
            .ok_or("missing function")?;
        Ok((
            ty,
            self.types.get(ty as usize).ok_or("missing function type")?,
        ))
    }

    fn helper(&self, name: &str, args: &[wasmparser::ValType]) -> Result<u32> {
        let index = *self
            .exports
            .get(name)
            .ok_or_else(|| format!("missing {name}"))?;
        let (_, signature) = self.signature(index)?;
        if signature.params() != args || !signature.results().is_empty() {
            return Err(format!("unexpected signature for {name}").into());
        }
        Ok(index)
    }

    fn wrap(&mut self, original: u32, event: Event) -> Result<()> {
        let (type_index, signature) = self.signature(original)?;
        if signature.results() != [wasmparser::ValType::I32] {
            return Err("expected a 32-bit return value".into());
        }
        let parameters = u32::try_from(signature.params().len())?;
        let index = self.imported + u32::try_from(self.functions.len() + self.wrappers.len())?;
        if self
            .wrappers
            .insert(
                original,
                Wrapper {
                    index,
                    type_index,
                    parameters,
                    event,
                },
            )
            .is_some()
        {
            return Err("multiple probe names identify the same Wasm function".into());
        }
        Ok(())
    }

    fn emit_marker(&self, function: &mut Function, event: i32) {
        function
            .instructions()
            .i32_const(event)
            .i32_const(0)
            .call(self.emit);
    }
}

impl Reencode for Instrumentation {
    type Error = std::convert::Infallible;

    fn function_index(&mut self, index: u32) -> std::result::Result<u32, reencode::Error> {
        // Rewrite calls, globals, exports, and table elements, including indirect calls.
        Ok(self
            .wrappers
            .get(&index)
            .map_or(index, |wrapper| wrapper.index))
    }

    fn parse_function_section(
        &mut self,
        functions: &mut FunctionSection,
        section: wasmparser::FunctionSectionReader<'_>,
    ) -> std::result::Result<(), reencode::Error> {
        reencode::utils::parse_function_section(self, functions, section)?;
        let mut wrappers: Vec<_> = self.wrappers.values().collect();
        wrappers.sort_unstable_by_key(|wrapper| wrapper.index);
        for wrapper in wrappers {
            functions.function(wrapper.type_index);
        }
        Ok(())
    }

    fn parse_code_section(
        &mut self,
        code: &mut CodeSection,
        section: wasmparser::CodeSectionReader<'_>,
    ) -> std::result::Result<(), reencode::Error> {
        reencode::utils::parse_code_section(self, code, section)?;
        let mut wrappers: Vec<_> = self.wrappers.iter().collect();
        wrappers.sort_unstable_by_key(|(_, wrapper)| wrapper.index);
        for (&original, wrapper) in wrappers {
            let mut function = Function::new([(1, ValType::I32)]);
            match wrapper.event {
                Event::Main => self.emit_marker(&mut function, 0),
                Event::Nt(event) => {
                    function
                        .instructions()
                        .i32_const(event as i32)
                        .call(self.enter);
                }
            }
            for parameter in 0..wrapper.parameters {
                function.instruction(&Instruction::LocalGet(parameter));
            }
            function
                .instructions()
                .call(original)
                .local_set(wrapper.parameters);
            match wrapper.event {
                Event::Main => self.emit_marker(&mut function, 1),
                Event::Nt(event) => {
                    function
                        .instructions()
                        .i32_const(event as i32)
                        .local_get(wrapper.parameters)
                        .call(self.leave);
                }
            }
            function.instructions().local_get(wrapper.parameters).end();
            code.function(&function);
        }
        Ok(())
    }
}

fn instrument(input: &[u8], candidates: &str) -> Result<(Vec<u8>, String)> {
    Validator::new().validate_all(input)?;
    let mut plan = Instrumentation::read(input)?;
    let i32_type = wasmparser::ValType::I32;
    plan.emit = plan.helper("wani_diff_emit", &[i32_type, i32_type])?;
    plan.enter = plan.helper("wani_diff_enter", &[i32_type])?;
    plan.leave = plan.helper("wani_diff_leave", &[i32_type, i32_type])?;
    let main = ["__main_argc_argv", "__main_void"]
        .into_iter()
        .filter_map(|name| plan.exports.get(name).copied())
        .collect::<Vec<_>>();
    let [main] = main.as_slice() else {
        return Err("expected one guest main".into());
    };
    plan.wrap(*main, Event::Main)?;

    let mut map = Vec::new();
    // The adapter supplies symbols from the Win32 SDK archive.
    // Select only functions that survived linking into this application.
    for name in candidates
        .lines()
        .collect::<std::collections::BTreeSet<_>>()
    {
        if let Some(&index) = plan.names.get(name) {
            if plan.signature(index)?.1.results() == [i32_type] {
                let id = u32::try_from(map.len())? + 2;
                plan.wrap(index, Event::Nt(id))?;
                map.push(format!("{id:08x} {name}\n"));
            }
        }
    }

    let mut module = Module::new();
    plan.parse_core_module(&mut module, Parser::new(0), input)?;
    let encoded = module.finish();
    Validator::new().validate_all(&encoded)?;
    Ok((encoded, map.concat()))
}

fn main() -> Result<()> {
    let mut arguments = env::args_os().skip(1);
    let [input, candidates, output, map] = [(); 4].map(|_| arguments.next());
    let (Some(input), Some(candidates), Some(output), Some(map), None) =
        (input, candidates, output, map, arguments.next())
    else {
        return Err(
            "usage: wani-ntapi-instrument <input.wasm> <candidates.txt> <output.wasm> <events.txt>"
                .into(),
        );
    };
    let (module, probes) = instrument(&fs::read(input)?, &fs::read_to_string(candidates)?)?;
    fs::write(output, module)?;
    fs::write(map, probes)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasmparser::{ElementItems, Operator};

    #[test]
    fn redirects_direct_calls_and_table_entries() -> Result<()> {
        let input = wat::parse_str(
            r#"(module
                (type $nt (func (param i64) (result i32)))
                (func (export "wani_diff_emit") (param i32 i32))
                (func (export "wani_diff_enter") (param i32))
                (func (export "wani_diff_leave") (param i32 i32))
                (func $NtExample (type $nt) i32.const -7)
                (func $main (export "__main_void") (result i32)
                    i64.const 7 call $NtExample drop
                    i64.const 8 i32.const 0 call_indirect (type $nt))
                (table 1 funcref)
                (elem (i32.const 0) func $NtExample)
                (func (export "wani_main") (result i32) call $main))"#,
        )?;
        let (output, events) = instrument(&input, "NtNotLinked\nNtExample\n")?;
        assert_eq!(events, "00000002 NtExample\n");

        let mut direct_calls = Vec::new();
        let mut table_entries = Vec::new();
        for section in Parser::new(0).parse_all(&output) {
            match section? {
                Payload::ElementSection(entries) => {
                    for entry in entries {
                        let ElementItems::Functions(functions) = entry?.items else {
                            panic!("expected direct element entries");
                        };
                        for function in functions {
                            table_entries.push(function?);
                        }
                    }
                }
                Payload::CodeSectionEntry(body) => {
                    let mut operators = body.get_operators_reader()?;
                    let mut calls = Vec::new();
                    while !operators.eof() {
                        if let Operator::Call { function_index } = operators.read()? {
                            calls.push(function_index);
                        }
                    }
                    direct_calls.push(calls);
                }
                _ => {}
            }
        }
        // Six original functions, then wrappers for main and NtExample.
        assert_eq!(table_entries, [7]);
        assert_eq!(direct_calls[4], [7]);
        assert_eq!(direct_calls[5], [6]);
        assert_eq!(direct_calls[6], [0, 4, 0]);
        assert_eq!(direct_calls[7], [1, 3, 2]);
        Ok(())
    }
}
