// https://tools.ietf.org/rfc/rfc5128.txt
// https://blog.csdn.net/bytxl/article/details/44344855

use flexi_logger::*;
use hbb_common::{bail, log, ResultType};
use hbbs::{common::*, ports_config, *};

const RMEM: usize = 0;

fn main() -> ResultType<()> {
    let _logger = Logger::try_with_env_or_str("info")?
        .log_to_stdout()
        .format(opt_format)
        .write_mode(WriteMode::Async)
        .start()?;
    let args = format!(
        "-c --config=[FILE] +takes_value 'Sets a custom config file'
        -p, --port=[NUMBER] 'Sets the listening port (default: [hbbs] port in ports.conf)'
        -s, --serial=[NUMBER(default=0)] 'Sets configure update serial number'
        -R, --rendezvous-servers=[HOSTS] 'Sets rendezvous servers, separated by comma'
        -u, --software-url=[URL] 'Sets download url of RustDesk software of newest version'
        -r, --relay-servers=[HOST] 'Sets the default relay servers, separated by comma'
        -M, --rmem=[NUMBER(default={RMEM})] 'Sets UDP recv buffer size, set system rmem_max first, e.g., sudo sysctl -w net.core.rmem_max=52428800. vi /etc/sysctl.conf, net.core.rmem_max=52428800, sudo sysctl –p'
        , --mask=[MASK] 'Determine if the connection comes from LAN, e.g. 192.168.0.0/16'
        -k, --key=[KEY] 'Only allow the client with the same key'",
    );
    let matches = init_args(&args, "hbbs", "RustDesk ID/Rendezvous Server");
    log::info!("Ports config: {}", ports_config::get_status());
    log::info!("Protocol: {}", ports_config::init_obfs());
    // 初始化远程权限检查配置
    jwt::init_check_remote_permission();
    // 优先级：-p > ports.conf > .env/--config 的 PORT > 官方默认
    let cli_port = matches
        .value_of("port")
        .map(|p| p.parse::<i32>())
        .transpose()?;
    let (port, source) = ports_config::resolve(
        cli_port,
        ports_config::hbbs_port_from_file(),
        get_env_port("PORT"),
        ports_config::hbbs_port(),
    );
    log::info!("hbbs port {} (from {})", port, source);
    if port < 3 {
        bail!("Invalid port");
    }
    let rmem = get_arg("rmem").parse::<usize>().unwrap_or(RMEM);
    let serial: i32 = get_arg("serial").parse().unwrap_or(0);
    crate::common::check_software_update();
    RendezvousServer::start(port, serial, &get_arg_or("key", "-".to_owned()), rmem)?;
    Ok(())
}
