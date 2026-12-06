use serde::Serialize;
const LIMIT: usize=64*1024;
#[derive(Debug,Serialize)] pub struct Report { pub bytes: usize, pub request_line: Option<String>, pub findings: Vec<Finding> }
#[derive(Debug,Serialize)] pub struct Finding { pub severity: &'static str, pub code: &'static str, pub detail: String }
fn add(v:&mut Vec<Finding>,severity:&'static str,code:&'static str,detail:impl Into<String>){v.push(Finding{severity,code,detail:detail.into()})}
/// Offline syntactic inspection only. Does not establish how a server will parse a request.
pub fn analyze(data:&[u8])->Report {
 let mut f=Vec::new();
 if data.len()>LIMIT { add(&mut f,"error","input_too_large",format!("Input exceeds {LIMIT} bytes; analysis is limited.")); return Report{bytes:data.len(),request_line:None,findings:f}; }
 let text=String::from_utf8_lossy(data); let (head,body)=match text.split_once("\r\n\r\n"){Some(x)=>x,None=>{add(&mut f,"warning","missing_header_terminator","No CRLF-CRLF header terminator found." );(text.as_ref(),"")}};
 let mut lines=head.split("\r\n"); let request_line=lines.next().map(str::to_owned);
 let mut cls=Vec::<String>::new(); let mut tes=Vec::<String>::new();
 for (idx,line) in lines.enumerate(){
  if line.starts_with(' ')||line.starts_with('\t'){add(&mut f,"high","obs_fold",format!("Header line {} begins with whitespace (obsolete folding).",idx+2));continue;}
  let Some((name,value))=line.split_once(':') else { if !line.is_empty(){add(&mut f,"warning","malformed_header",format!("Header line {} has no colon.",idx+2));} continue;};
  if name.trim()!=name {add(&mut f,"high","whitespace_before_colon",format!("Header line {} has whitespace around the field name.",idx+2));}
  if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric()||b"!#$%&'*+-.^_`|~".contains(&b)){add(&mut f,"high","invalid_header_name",format!("Header line {} has an invalid field name.",idx+2));}
  let n=name.trim().to_ascii_lowercase(); let v=value.trim().to_owned();
  if n=="content-length" { for x in v.split(','){cls.push(x.trim().to_owned());} }
  if n=="transfer-encoding" {tes.extend(v.split(',').map(|x|x.trim().to_ascii_lowercase()));}
 }
 if cls.len()>1 {add(&mut f,"high","multiple_content_length",format!("Found {} Content-Length values.",cls.len()));}
 let parsed:Vec<_>=cls.iter().map(|x|x.parse::<usize>()).collect();
 if parsed.iter().any(|x|x.is_err()) {add(&mut f,"high","invalid_content_length","Content-Length is not a valid non-negative decimal integer.");}
 if parsed.iter().filter_map(|x|x.as_ref().ok()).collect::<std::collections::HashSet<_>>().len()>1 {add(&mut f,"critical","conflicting_content_length","Content-Length values disagree.");}
 if !tes.is_empty() && !cls.is_empty(){add(&mut f,"critical","te_cl_ambiguity","Transfer-Encoding and Content-Length coexist; parser disagreement risk requires server-side validation.");}
 if !tes.is_empty() && tes.last().map(String::as_str)!=Some("chunked"){add(&mut f,"high","unsupported_transfer_encoding","Transfer-Encoding does not end in chunked; parser behavior may vary.");}
 if let Some(Ok(n))=parsed.first(){if tes.is_empty() && body.as_bytes().len()<*n{add(&mut f,"medium","incomplete_body",format!("Body has {} bytes but Content-Length declares {n}.",body.len()));}}
 if tes.iter().any(|x|x=="chunked") && !body.is_empty() && !body.contains("0\r\n\r\n"){add(&mut f,"medium","chunked_termination_unclear","Body does not visibly contain a canonical terminating zero chunk.");}
 Report{bytes:data.len(),request_line,findings:f}
}
#[cfg(test)] mod tests { use super::*;
 #[test] fn mixed_case_te_cl_detected(){let r=analyze(b"POST / HTTP/1.1\r\ntransfer-encoding: chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n");assert!(r.findings.iter().any(|x|x.code=="te_cl_ambiguity"));}
 #[test] fn duplicate_equal_length_flagged(){let r=analyze(b"POST / HTTP/1.1\r\nContent-Length: 2\r\ncontent-length: 2\r\n\r\nhi");assert!(r.findings.iter().any(|x|x.code=="multiple_content_length"));}
 #[test] fn whitespace_and_fold_detected(){let r=analyze(b"GET / HTTP/1.1\r\nHost : a\r\n folded\r\n\r\n");assert!(r.findings.iter().any(|x|x.code=="whitespace_before_colon"));assert!(r.findings.iter().any(|x|x.code=="obs_fold"));}
 #[test] fn size_limit(){let r=analyze(&vec![b'a';LIMIT+1]);assert_eq!(r.findings[0].code,"input_too_large");}
}
