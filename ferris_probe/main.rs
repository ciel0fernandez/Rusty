mod analyze;
mod scanner;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::{fs::File, io::{BufRead, BufReader}, path::PathBuf};
use url::Url;

#[derive(Parser)]
#[command(name="ferris-probe", version, about="Safe HTTP response probe and offline request analyzer")]
struct Cli { #[command(subcommand)] command: Command }

#[derive(Subcommand)]
enum Command {
    /// Send bounded, ordinary GET/HEAD requests and inspect responses.
    Scan {
        #[arg(short='u', long="url", value_name="URL")]
        urls: Vec<String>,
        /// Read one URL per line (blank lines and # comments ignored).
        #[arg(short='i', long="input")]
        input: Option<PathBuf>,
        #[arg(long, default_value_t=1.0)] rate: f64,
        #[arg(long, default_value_t=2)] concurrency: usize,
        #[arg(long, default_value_t=10)] timeout: u64,
        #[arg(long, default_value_t=20)] max_targets: usize,
        #[arg(long)] head: bool,
        /// Make two requests per target and report differences between their responses.
        #[arg(long)] baseline: bool,
        #[arg(long)] allow_private: bool,
        #[arg(short, long)] output: Option<PathBuf>,
    },
    /// Analyze a local raw HTTP request fixture offline; never sends it.
    Analyze { #[arg(short, long)] file: PathBuf },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli=Cli::parse();
    match cli.command {
        Command::Analyze{file} => {
            let data=std::fs::read(&file).with_context(|| format!("read {}",file.display()))?;
            let report=analyze::analyze(&data);
            println!("{}",serde_json::to_string_pretty(&report)?);
            if !report.findings.is_empty() { std::process::exit(2); }
        }
        Command::Scan{urls,input,rate,concurrency,timeout,max_targets,head,baseline,allow_private,output} => {
            anyhow::ensure!(rate.is_finite() && rate > 0.0 && rate <= 100.0,"--rate must be in (0,100]");
            anyhow::ensure!((1..=32).contains(&concurrency),"--concurrency must be 1..32");
            anyhow::ensure!(timeout > 0 && timeout <= 120,"--timeout must be 1..120 seconds");
            anyhow::ensure!((1..=500).contains(&max_targets),"--max-targets must be 1..500");
            let mut targets=urls;
            if let Some(path)=input {
                for line in BufReader::new(File::open(&path).with_context(||format!("open {}",path.display()))?).lines() {
                    let line=line?; let s=line.trim();
                    if !s.is_empty() && !s.starts_with('#') { targets.push(s.to_owned()); }
                }
            }
            anyhow::ensure!(!targets.is_empty(),"provide at least one --url or --input");
            anyhow::ensure!(targets.len()<=max_targets,"{} targets exceed --max-targets {}",targets.len(),max_targets);
            let mut parsed=Vec::new();
            for raw in targets {
                let u=Url::parse(&raw).with_context(||format!("invalid URL: {raw}"))?;
                anyhow::ensure!(matches!(u.scheme(),"http"|"https"),"only http and https URLs are supported");
                anyhow::ensure!(u.username().is_empty() && u.password().is_none(),"credentials in URL are refused");
                parsed.push(u);
            }
            let results=scanner::scan(parsed,rate,concurrency,timeout,head,baseline,allow_private).await?;
            if let Some(path)=output {
                use tokio::io::AsyncWriteExt;
                let mut f=tokio::fs::File::create(&path).await.with_context(||format!("create {}",path.display()))?;
                for r in &results { f.write_all(serde_json::to_string(r)?.as_bytes()).await?; f.write_all(b"\n").await?; }
                f.flush().await?;
                eprintln!("Wrote {} JSONL records to {}",results.len(),path.display());
            }
            for r in results { println!("{}",serde_json::to_string(&r)?); }
        }
    }
    Ok(())
}
