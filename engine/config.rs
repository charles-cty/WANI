// SPDX-License-Identifier: Apache-2.0
use wasmtime::{Config, ModuleVersionStrategy, Result};

pub fn aot_config() -> Result<Config> {
    let mut config = Config::new();
    config.target("x86_64-pc-windows-msvc")?;
    config.module_version(ModuleVersionStrategy::Custom("wani-native64-4".into()))?;
    config.wasm_memory64(true);
    config.wasm_custom_page_sizes(false);
    config.consume_fuel(true);
    config.epoch_interruption(true);
    // Production and test loaders run inside the isolated WANI worker.
    unsafe { config.wani_native_addresses() };
    Ok(config)
}
