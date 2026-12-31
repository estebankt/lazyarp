mod app;
mod cli;
mod network;
mod oui;
mod tui;
mod ui;

use app::{AppState, SharedState};
use network::interface::{can_open_raw_socket, describe_interfaces, select_interface};
use network::scanner::{run_scanner, ScanMode};
use network::{mdns, port_scanner, ssdp};
use std::process::ExitCode;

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

    let shared = SharedState::new(AppState::new(iface.name.clone(), mode == ScanMode::Passive));
    tokio::spawn(run_scanner(iface.clone(), shared.clone(), mode));
    tokio::spawn(mdns::run_mdns_listener(shared.clone(), iface.ip));
    tokio::spawn(ssdp::run_ssdp_listener(shared.clone(), iface.ip));
    tokio::spawn(port_scanner::run_port_scans(shared.clone()));

    tui::run(shared).await
}
