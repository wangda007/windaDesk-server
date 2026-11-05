use clap::App;
mod common;
mod ports_config;
mod relay_server;
mod reporter;
use common::get_env_port;
use flexi_logger::*;
use hbb_common::{log, ResultType};
use relay_server::*;
mod version;

fn main() -> ResultType<()> {
    let _logger = Logger::try_with_env_or_str("info")?
        .log_to_stdout()
        .format(opt_format)
        .write_mode(WriteMode::Async)
        .start()?;
    let args = format!(
        "-p, --port=[NUMBER] 'Sets the listening port (default: [hbbr] port in ports.conf)'
        -k, --key=[KEY] 'Only allow the client with the same key'
        ",
    );
    let matches = App::new("hbbr")
        .version(version::VERSION)
        .author("Purslane Ltd. <info@rustdesk.com>")
        .about("RustDesk Relay Server")
        .args_from_usage(&args)
        .get_matches();
    if let Ok(v) = ini::Ini::load_from_file(".env") {
        if let Some(section) = v.section(None::<String>) {
            section.iter().for_each(|(k, v)| std::env::set_var(k, v));
        }
    }
    log::info!("Ports config: {}", ports_config::get_status());
    log::info!("Protocol: {}", ports_config::init_obfs());
    // 优先级：-p > ports.conf > .env 的 PORT(hbbs 端口)+1 > 官方默认
    let cli_port = matches
        .value_of("port")
        .map(|p| p.parse::<i32>())
        .transpose()?;
    let (port, source) = ports_config::resolve(
        cli_port,
        ports_config::hbbr_port_from_file(),
        get_env_port("PORT").map(|p| p + 1),
        ports_config::hbbr_port(),
    );
    log::info!("hbbr port {} (from {})", port, source);
    start(
        &port.to_string(),
        matches
            .value_of("key")
            .unwrap_or(&std::env::var("KEY").unwrap_or_default()),
    )?;
    Ok(())
}
