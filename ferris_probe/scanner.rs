use anyhow::{Context,Result};
use futures::{stream,StreamExt};
use reqwest::{header::HeaderMap, Client, Method, StatusCode};
use serde::Serialize;
use std::{net::IpAddr,sync::Arc,time::Duration};
use tokio::sync::Mutex;
use url::Url;
const BODY_CAP:usize=64*1024;
#[derive(Debug,Serialize,Clone)] pub struct Finding { pub severity:&'static str,pub code:&'static str,pub detail:String }
#[derive(Debug,Serialize,Clone)] pub struct ScanResult { pub url:String,pub status:Option<u16>,pub title:Option<String>,pub bytes_read:usize,pub findings:Vec<Finding>,pub error:Option<String> }
fn finding(v:&mut Vec<Finding>,s:&'static str,c:&'static str,d:impl Into<String>){v.push(Finding{severity:s,code:c,detail:d.into()})}
fn count(h:&HeaderMap,n:&str)->usize { h.get_all(n).iter().count() }
fn inspect_headers(h:&HeaderMap,https:bool,status:StatusCode)->Vec<Finding>{
 let mut f=Vec::new(); let cl=count(h,"content-length"); let te=count(h,"transfer-encoding");
 if cl>1 {finding(&mut f,"high","duplicate_content_length",format!("Response exposes {cl} Content-Length fields."));}
 if cl>0&&te>0 {finding(&mut f,"high","te_cl_response_ambiguity","Response exposes both Transfer-Encoding and Content-Length." );}
 for name in ["strict-transport-security","content-security-policy","x-content-type-options","x-frame-options"] {let n=count(h,name);if n>1 {finding(&mut f,"medium","duplicate_security_header",format!("{name} occurs {n} times."));}}
 if https && status.is_success() && count(h,"strict-transport-security")==0 {finding(&mut f,"info","missing_hsts","Successful HTTPS response lacks HSTS; informational observation, not a confirmed vulnerability." );}
 f
}
async fn private_guard(u:&Url,allow:bool)->Result<()> {
 if allow {return Ok(())} let host=u.host_str().context("URL has no host")?;
 if let Ok(ip)=host.parse::<IpAddr>() {anyhow::ensure!(!private_ip(ip),"private, loopback, or link-local address blocked (use --allow-private only for an authorized local target)");return Ok(())}
 let port=u.port_or_known_default().context("missing port")?;
 let addrs=tokio::net::lookup_host((host,port)).await.with_context(||format!("DNS lookup failed for {host}"))?;
 let mut found=false; for a in addrs {found=true;anyhow::ensure!(!private_ip(a.ip()),"DNS for {host} includes a private, loopback, or link-local address; blocked (use --allow-private only for an authorized local target)");}
 anyhow::ensure!(found,"DNS returned no addresses for {host}"); Ok(())
}
fn private_ip(ip:IpAddr)->bool {match ip {IpAddr::V4(x)=>x.is_private()||x.is_loopback()||x.is_link_local()||x.is_unspecified(),IpAddr::V6(x)=>x.is_loopback()||x.is_unspecified()||x.is_unique_local()||x.is_unicast_link_local()}}
struct Gate { next:tokio::time::Instant, interval:Duration }
impl Gate { async fn wait(&mut self){let now=tokio::time::Instant::now();if self.next>now {tokio::time::sleep_until(self.next).await;} self.next=self.next.max(tokio::time::Instant::now())+self.interval;} }
async fn one(client:&Client,u:&Url,method:Method,gate:&Mutex<Gate>,allow:bool)->ScanResult {
 let mut out=ScanResult{url:u.to_string(),status:None,title:None,bytes_read:0,findings:vec![],error:None};
 if let Err(e)=private_guard(u,allow).await {out.error=Some(e.to_string());return out}
 gate.lock().await.wait().await;
 let res=client.request(method,u.clone()).send().await;
 match res {Err(e)=>out.error=Some(e.to_string()),Ok(mut r)=>{out.status=Some(r.status().as_u16());out.findings=inspect_headers(r.headers(),u.scheme()=="https",r.status());
  if let Some(v)=r.headers().get("server"){let _=v;}
  let mut body=Vec::new();while body.len()<BODY_CAP {match r.chunk().await {Ok(Some(c))=>{let take=(BODY_CAP-body.len()).min(c.len());body.extend_from_slice(&c[..take]);if take<c.len(){break}},Ok(None)=>break,Err(e)=>{out.error=Some(format!("body read: {e}"));break}}}
  out.bytes_read=body.len();let text=String::from_utf8_lossy(&body);let low=text.to_ascii_lowercase();if let Some(p)=low.find("<title"){if let Some(a)=text[p..].find('>'){if let Some(b)=text[p+a+1..].find("</title>"){out.title=Some(text[p+a+1..p+a+1+b].trim().chars().take(256).collect());}}}
 }} out
}
pub async fn scan(urls:Vec<Url>,rate:f64,concurrency:usize,timeout:u64,head:bool,baseline:bool,allow:bool)->Result<Vec<ScanResult>>{
 let client=Client::builder().redirect(reqwest::redirect::Policy::none()).timeout(Duration::from_secs(timeout)).build()?;
 let gate=Arc::new(Mutex::new(Gate{next:tokio::time::Instant::now(),interval:Duration::from_secs_f64(1.0/rate)}));
 let jobs=stream::iter(urls.into_iter().map(|u|{let c=client.clone();let g=gate.clone();async move{let method=if head{Method::HEAD}else{Method::GET};let mut first=one(&c,&u,method.clone(),&g,allow).await;if baseline {let second=one(&c,&u,method,&g,allow).await;if first.status!=second.status {finding(&mut first.findings,"medium","baseline_status_changed",format!("Status changed between two requests: {:?} then {:?}.",first.status,second.status));}let a=first_server_placeholder(&first);let b=first_server_placeholder(&second);if a!=b{finding(&mut first.findings,"medium","baseline_response_changed","Response metadata differed between two requests." );}} first}})).buffer_unordered(concurrency).collect::<Vec<_>>().await;
 Ok(jobs)
}
fn first_server_placeholder(_: &ScanResult)->Option<String>{None}
#[cfg(test)] mod tests {use super::*;#[test]fn private_ips(){assert!(private_ip("127.0.0.1".parse().unwrap()));assert!(private_ip("192.168.1.2".parse().unwrap()));assert!(!private_ip("8.8.8.8".parse().unwrap()));}#[test]fn mixed_case_header_names_are_case_insensitive(){let mut h=HeaderMap::new();h.append("Content-Length", "1".parse().unwrap());h.append("content-length", "2".parse().unwrap());assert!(inspect_headers(&h,false,StatusCode::OK).iter().any(|f|f.code=="duplicate_content_length"));}}
