mod app;
mod cli;
mod device;
mod identify;
mod json;
mod memory;
mod network;
mod oui;
mod tui;
mod ui;

use app::{AppState, SharedState};
use memory::Store;
use network::interface::{
    can_open_raw_socket, describe_interfaces, own_hostname, select_interface,
};
use network::scanner::{run_scanner, ScanMode};
use network::{mdns, port_scanner, rdns, ssdp};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

fn main() -> ExitCode {
    let args = std::env::args_os().skip(1);
    let command = match cli::parse(args.map(|a| a.to_string_lossy().into_owned())) {
        Ok(command) => command,
        Err(message) => {
            eprintln!("lazyarp: {message}\nTry 'lazyarp --help'.");
            return ExitCode::from(2);
        }
    };

    let result = match command {
        cli::Command::Run(options) => start(options),
        cli::Command::ListInterfaces => {
            print!("{}", describe_interfaces());
            Ok(())
        }
        cli::Command::Help => {
            print!("{}", cli::HELP);
            Ok(())
        }
        cli::Command::Version => {
            println!("lazyarp {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("lazyarp: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn start(options: cli::Options) -> anyhow::Result<()> {
    let runtime = tokio::runtime::Runtime::new()?;
    let result = runtime.block_on(run(options));
    // Don't wait for a sweep that is still running in a blocking thread.
    runtime.shutdown_background();
    result
}

async fn run(options: cli::Options) -> anyhow::Result<()> {
    let iface = select_interface(options.interface.as_deref())?;
    let mode = if can_open_raw_socket(&iface.name)? {
        ScanMode::Active
    } else {
        ScanMode::Passive
    };

    // Parsing the vendor table takes a moment; do it before a device needs it.
    std::thread::spawn(oui::lookup::preload);

    let mut state = AppState::new(iface.clone(), mode == ScanMode::Passive);
    state.own_hostname = own_hostname();
    state.port_scans_on = !options.no_port_scan;
    let store = Arc::new(Store::open());
    match store.load() {
        Ok(memory) => state.remember(memory),
        Err(e) if options.json => eprintln!("lazyarp: {e:#}"),
        Err(e) => state.push_log(format!("No devices from earlier: {e:#}")),
    }

    let shared = SharedState::new(state);
    tokio::spawn(run_scanner(iface.clone(), shared.clone(), mode));
    tokio::spawn(mdns::run_mdns(shared.clone(), iface.clone()));
    tokio::spawn(ssdp::run_ssdp(shared.clone(), iface.clone()));
    tokio::spawn(rdns::run_reverse_dns(shared.clone(), iface));
    tokio::spawn(port_scanner::run_port_scans(shared.clone()));

    if options.json {
        json::print_scan(&shared).await?;
    } else {
        tokio::spawn(save_regularly(shared.clone(), store.clone()));
        tui::run(shared.clone()).await?;
    }
    let update = shared.lock().to_save();
    if let Err(e) = store.save(update) {
        // Only a warning: the scan itself went well.
        eprintln!("lazyarp: {e:#}");
    }
    Ok(())
}

/// Save soon after the first sweep, then now and then, and when asked to. The
/// final save happens at the end; this one is for when we don't get there.
async fn save_regularly(shared: SharedState, store: Arc<Store>) {
    let mut pause = Duration::from_secs(20);
    loop {
        tokio::select! {
            _ = tokio::time::sleep(pause) => {}
            _ = shared.save_requested() => {}
        }
        pause = Duration::from_secs(300);
        let (update, store) = (shared.lock().to_save(), store.clone());
        let result = tokio::task::spawn_blocking(move || store.save(update)).await;
        if let Ok(Err(e)) = result {
            shared.log(format!("Can't save the device list: {e:#}"));
        }
    }
}
