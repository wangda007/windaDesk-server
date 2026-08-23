// Reads the `init.conf` file sitting next to the hbbs/hbbr executable and
// exports its values as environment variables consumed by the rest of the
// server (DB_URL, KEY, RELAY-SERVERS...). The working directory is switched
// to the executable directory first, so key files (id_ed25519[.pub]) and
// init.conf always live next to the binaries no matter where they are
// launched from.
use hbb_common::log;
use ini::Ini;

pub const CONFIG_FILE: &str = "init.conf";

fn get(section: &ini::Properties, name: &str) -> String {
    section
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim().to_owned())
        .unwrap_or_default()
}

// `for_hbbs`: hbbs additionally needs the database url and relay server.
pub fn load(for_hbbs: bool) {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let _ = std::env::set_current_dir(dir);
        }
    }
    let conf = match Ini::load_from_file(CONFIG_FILE) {
        Ok(v) => v,
        Err(err) => {
            println!(
                "Fatal error: cannot read {CONFIG_FILE} (must be in the same directory as hbbs/hbbr): {err}"
            );
            std::process::exit(1);
        }
    };
    let Some(section) = conf.section(None::<String>) else {
        println!("Fatal error: {CONFIG_FILE} is empty");
        std::process::exit(1);
    };

    // Empty key -> "_": auto-generate a key pair (id_ed25519[.pub]) and
    // enforce the generated key.
    let mut key = get(section, "key");
    if key.is_empty() {
        key = "_".to_owned();
    }
    std::env::set_var("KEY", key);

    if !for_hbbs {
        return;
    }

    let db_name = get(section, "db_name");
    let db_user = get(section, "db_user");
    let db_pass = get(section, "db_pass");
    let mut db_host = get(section, "db_host");
    let mut db_port = get(section, "db_port");
    if db_host.is_empty() {
        db_host = "127.0.0.1".to_owned();
    }
    if db_port.is_empty() {
        db_port = "3306".to_owned();
    }
    if db_name.is_empty() || db_user.is_empty() {
        println!("Fatal error: db_name and db_user must be set in {CONFIG_FILE}");
        std::process::exit(1);
    }
    std::env::set_var(
        "DB_URL",
        format!("mysql://{db_user}:{db_pass}@{db_host}:{db_port}/{db_name}"),
    );

    let max_conns = get(section, "max_database_connections");
    if !max_conns.is_empty() {
        std::env::set_var("MAX_DATABASE_CONNECTIONS", max_conns);
    }

    let mut relay = get(section, "relay_ip");
    if relay.is_empty() {
        relay = "127.0.0.1".to_owned();
    }
    if !relay.contains(':') {
        relay = format!("{}:{}", relay, hbb_common::config::RELAY_PORT);
    }
    std::env::set_var("RELAY-SERVERS", &relay);
    log::info!("{CONFIG_FILE} loaded, relay-servers={relay}");
}
