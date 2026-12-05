use anyhow::{Context, Result};
use futures::{stream, StreamExt};
use reqwest::{Client, Method};
use serde::Serialize;
use std::{collections::{HashSet}, fs::File, io::{BufWriter, Write}, sync::Arc, time::Duration};
use tokio::{sync::{Mutex, Semaphore}, time::Instant};
use url::Url;
use crate::{fingerprint::{fingerprint, matches_baseline, Fingerprint}, urls::{directory_url, normalize_word}};

pub struct ScanConfig { base:Url, words:Vec<String>, mode:Mode, depth:usize, concurrency:usize, rate:f64, timeout:Duration, agent:String, output:Option<std::path::PathBuf>, include_all:bool, statuses:Option<HashSet<u16>>, similarity:f64 }
enum Mode { Dir, Param(String) }
impl ScanConfig {
 pub fn dir(base:Url,words:Vec<String>,depth:usize,concurrency:usize,rate:f64,timeout:Duration,agent:String,output:Option<std::path::PathBuf>,include_all:bool,status:Option<String>,similarity:f64)->Self{Self::new(base,words,Mode::Dir,depth,concurrency,rate,timeout,agent,output,include_all,status,similarity)}
 pub fn param(base:Url,words:Vec<String>,value:String,concurrency:usize,rate:f64,timeout:Duration,agent:String,output:Option<std::path::PathBuf>,include_all:bool,status:Option<String>,similarity:f64)->Self{Self::new(base,words,Mode::Param(value),0,concurrency,rate,timeout,agent,output,include_all,status,similarity)}
 fn new(base:Url,words:Vec<String>,mode:Mode,depth:usize,concurrency:usize,rate:f64,timeout:Duration,agent:String,output:Option<std::path::PathBuf>,include_all:bool,status:Option<String>,similarity:f64)->Self {let statuses=status.map(|s|s.split(',').filter_map(|x|x.trim().parse().ok()).collect());Self{base,words,mode,depth,concurrency,rate,timeout,agent,output,include_all,statuses,similarity}}
}
#[derive(Serialize)] struct Record {url:String,status:u16,length:usize,title:String}
struct Gate { semaphore:Semaphore, next:Mutex<Instant>, interval:Duration }
impl Gate { async fn acquire(&self)->tokio::sync::SemaphorePermit<'_>{let p=self.semaphore.acquire().await.unwrap();let mut n=self.next.lock().await;let now=Instant::now();if *n>now {tokio::time::sleep_until(*n).await;} *n=Instant::now()+self.interval;drop(n);p} }
async fn fetch(client:&Client,url:Url,gate:Arc<Gate>)->Result<(u16,String)> { let _permit=gate.acquire().await; let r=client.get(url).send().await?; let status=r.status().as_u16(); let body=r.text().await.unwrap_or_default(); Ok((status,body)) }
fn build_url(cfg:&ScanConfig, word:&str, prefix:&Url)->Result<Url>{match &cfg.mode {Mode::Dir=>{ let w=normalize_word(word); if prefix.as_str()==cfg.base.as_str() { directory_url(&cfg.base,prefix,&w) } else { let raw=format!("{}{}/",prefix.as_str().trim_end_matches('/'),w); let u=Url::parse(&raw)?; if u.scheme()!=cfg.base.scheme()||u.host_str()!=cfg.base.host_str()||u.port_or_known_default()!=cfg.base.port_or_known_default(){anyhow::bail!("generated URL leaves origin")} Ok(u) } },Mode::Param(value)=>{let mut u=cfg.base.clone();u.query_pairs_mut().append_pair(word,value);Ok(u)}}}
pub async fn run_scan(cfg:ScanConfig)->Result<()> {
 let client=Client::builder().timeout(cfg.timeout).user_agent(&cfg.agent).redirect(reqwest::redirect::Policy::limited(5)).build()?;
 let gate=Arc::new(Gate{semaphore:Semaphore::new(cfg.concurrency),next:Mutex::new(Instant::now()),interval:Duration::from_secs_f64(1.0/cfg.rate)});
 let template=cfg.base.as_str().to_string(); let mut baseline=Vec::<Fingerprint>::new();
 for i in 0..3 {let probe=match &cfg.mode {Mode::Dir=>{let u=template.replace("FUZZ",&format!("ferris-nonexistent-{}-{}",i,Instant::now().elapsed().as_nanos()));Url::parse(&u)?},Mode::Param(_)=>{let mut u=cfg.base.clone();u.query_pairs_mut().append_pair(&format!("ferris_missing_{}_{}",i,Instant::now().elapsed().as_nanos()),"x");u}}; if let Ok((s,b))=fetch(&client,probe,gate.clone()).await {baseline.push(fingerprint(s,&b,"ferris"));} }
 let mut writer=cfg.output.as_ref().map(|p|File::create(p).map(BufWriter::new)).transpose().with_context(||"cannot create JSONL output")?;
 let mut queue=vec![(cfg.base.clone(),0usize)]; let mut visited=HashSet::new(); let mut count=0usize; let mut errors=0usize; let mut forbidden=0usize;
 while let Some((prefix,level))=queue.pop() { if !visited.insert(prefix.as_str().to_string()){continue;} let jobs=stream::iter(cfg.words.iter().cloned().map(|w|{let url=build_url(&cfg,&w,&prefix);async { (w,url) }})).buffer_unordered(cfg.concurrency);
  let mut discovered=Vec::new(); tokio::pin!(jobs); while let Some((word,res))=jobs.next().await {let url=match res{Ok(u)=>u,Err(_)=>{errors+=1;continue}}; match fetch(&client,url.clone(),gate.clone()).await {Ok((status,body))=>{count+=1;if status==403||status==429{forbidden+=1;} let fp=fingerprint(status,&body,&word);let matched=matches_baseline(&fp,&baseline,cfg.similarity);let pass=cfg.include_all||!matched;let status_ok=cfg.statuses.as_ref().map(|s|s.contains(&status)).unwrap_or(true);if pass&&status_ok {let rec=Record{url:url.to_string(),status,length:body.len(),title:fp.title.clone()};println!("{} {} len={} title={}",status,url,body.len(),fp.title);if let Some(w)=writer.as_mut(){serde_json::to_writer(&mut **w,&rec)?;writeln!(&mut **w)?;} if matches!(&cfg.mode,Mode::Dir)&&level<cfg.depth&&(body.to_lowercase().contains("<html")||url.path().ends_with('/'))&&status<400 {discovered.push(url);} }},Err(e)=>{errors+=1;eprintln!("request failed for {}: {}",url,e);}} }
  if matches!(&cfg.mode,Mode::Dir)&&level<cfg.depth {for u in discovered {if !visited.contains(u.as_str()){queue.push((u,level+1));}}}
 }
 if let Some(w)=writer.as_mut(){w.flush()?;} println!("Summary: requests={}, errors={}, calibration_baselines={}, possible WAF/rate-limit responses (403/429)={}",count,errors,baseline.len(),forbidden);Ok(())
}
