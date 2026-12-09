// SPDX-License-Identifier: Apache-2.0
use wasmtime_standard::{Config, ModuleVersionStrategy, Result};

pub fn aot_config() -> Result<Config> {
    let mut config = Config::new();
    config.target("x86_64-pc-windows-msvc")?;
    config.module_version(ModuleVersionStrategy::Custom("wani-standard32-3".into()))?;
    config.wasm_memory64(false);
    config.wasm_multi_memory(false);
    config.wasm_custom_page_sizes(false);
    config.wasm_threads(true);
    config.shared_memory(true);
    config.consume_fuel(true);
    config.epoch_interruption(true);
    config.memory_reservation(0);
    config.memory_guard_size(0);
    config.memory_reservation_for_growth(0);
    Ok(config)
}
