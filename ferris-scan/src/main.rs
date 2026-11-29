use clap::Parser;
use colored::*;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::timeout;

/// High-performance asynchronous TCP port scanner written in Rust.
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// Target IP address to scan (e.g., 127.0.0.1)
    #[arg(short, long)]
    target: IpAddr,

    /// Start of port range
    #[arg(short, long, default_value_t = 1)]
    start_port: u16,

    /// End of port range
    #[arg(short, long, default_value_t = 1024)]
    end_port: u16,

    /// Connection timeout in milliseconds
    #[arg(long, default_value_t = 250)]
    timeout_ms: u64,

    /// Maximum concurrent worker tasks
    #[arg(short, long, default_value_t = 500)]
    concurrency: usize,
}

/// Asynchronously attempts to establish a TCP handshake with the target port.
async fn scan_port(target: IpAddr, port: u16, timeout_duration: Duration) -> Option<u16> {
    let socket_address = SocketAddr::new(target, port);

    // Enforce a strict connection timeout to avoid hanging on filtered packets
    match timeout(timeout_duration, TcpStream::connect(socket_address)).await {
        Ok(Ok(_)) => Some(port),
        _ => None,
    }
}

#[tokio::main]
async fn main() {
    let args = Args::parse();

    if args.start_port > args.end_port {
        eprintln!("{}", "Error: --start-port cannot be greater than --end-port".red().bold());
        std::process::exit(1);
    }

    println!("{}", "=======================================".cyan());
    println!("{} {}", "⚡ FerrisScan - Target:".bold(), args.target.to_string().yellow());
    println!("{} {}-{}", "🔍 Scanning Range:".bold(), args.start_port, args.end_port);
    println!("{} {} threads", "🚀 Max Concurrency:".bold(), args.concurrency);
    println!("{}", "=======================================".cyan());

    let timeout_duration = Duration::from_millis(args.timeout_ms);
    let semaphore = Arc::new(Semaphore::new(args.concurrency));
    let mut tasks = Vec::with_capacity((args.end_port - args.start_port + 1) as usize);

    for port in args.start_port..=args.end_port {
        let permit = Arc::clone(&semaphore);
        let target = args.target;

        // Spawn a Tokio task managed under the bounded semaphore permit
        let task = tokio::spawn(async move {
            let _permit_guard = permit.acquire_owned().await.expect("Semaphore corrupted");
            scan_port(target, port, timeout_duration).await
        });

        tasks.push(task);
    }

    let mut open_ports = Vec::new();

    // Await task resolution and print open ports in real-time
    for task in tasks {
        if let Ok(Some(open_port)) = task.await {
            println!("  [+] Port {:<5} {}", open_port.to_string().green().bold(), "OPEN".bright_green());
            open_ports.push(open_port);
        }
    }

    println!("{}", "---------------------------------------".cyan());
    println!("{} Found {} open port(s).", "Scan finished:".bold(), open_ports.len().to_string().yellow());
}
