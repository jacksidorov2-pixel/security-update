use reqwest::{Client as HttpClient,redirect::Policy};
use serde_json::{Value,json};
use std::{error::Error,path::Path,time::Duration};
use url::Url;

const ENV_FILE:&str="ISEC_MATTERMOST_WEBHOOK_FILE";
const MAX_FILE_BYTES:u64=4096;
const MAX_TEXT_CHARS:usize=4000;

#[derive(Clone)]
pub(super) struct Client{
    url:Url,
    http:HttpClient,
}

impl Client{
    pub(super) fn from_env()->Result<Option<Self>,Box<dyn Error>>{
        let Some(path)=std::env::var_os(ENV_FILE)else{return Ok(None)};
        let path=Path::new(&path);
        let metadata=std::fs::metadata(path)?;
        if !metadata.is_file(){return Err(format!("{ENV_FILE} must reference a regular file").into())}
        if metadata.len()==0||metadata.len()>MAX_FILE_BYTES{return Err(format!("{ENV_FILE} must contain 1..={MAX_FILE_BYTES} bytes").into())}
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode()&0o007!=0{return Err(format!("{ENV_FILE} must not be accessible to other users").into())}
        }
        let raw=std::fs::read_to_string(path)?;
        Self::from_url(raw.trim(),false).map(Some)
    }

    fn from_url(raw:&str,allow_http:bool)->Result<Self,Box<dyn Error>>{
        let url=Url::parse(raw)?;
        if url.scheme()!="https"&&!(allow_http&&url.scheme()=="http"){return Err("Mattermost webhook URL must use HTTPS".into())}
        if url.host_str().is_none()||!url.username().is_empty()||url.password().is_some()||url.fragment().is_some(){return Err("Mattermost webhook URL has unsupported components".into())}
        let http=HttpClient::builder().redirect(Policy::none()).timeout(Duration::from_secs(10)).build()?;
        Ok(Self{url,http})
    }

    pub(super) async fn send_text(&self,text:&str)->Result<(),&'static str>{
        let body=payload(text);
        match self.http.post(self.url.clone()).json(&body).send().await{
            Ok(response) if response.status().is_success()=>Ok(()),
            Ok(response) if response.status().is_client_error()=>Err("http_4xx"),
            Ok(response) if response.status().is_server_error()=>Err("http_5xx"),
            Ok(_)=>Err("http_unexpected"),
            Err(error) if error.is_timeout()=>Err("timeout"),
            Err(_)=>Err("transport"),
        }
    }

    #[cfg(test)]
    fn test_url(raw:&str)->Result<Self,Box<dyn Error>>{Self::from_url(raw,true)}
}

fn payload(text:&str)->Value{
    let text:String=text.chars().take(MAX_TEXT_CHARS).collect();
    json!({"text":text})
}

#[cfg(test)]
mod tests{
    use super::*;

    #[test]
    fn only_https_is_accepted_for_configured_webhooks(){
        assert!(Client::from_url("https://mattermost.example/hooks/token",false).is_ok());
        assert!(Client::from_url("http://mattermost.example/hooks/token",false).is_err());
        assert!(Client::from_url("https://user:secret@mattermost.example/hooks/token",false).is_err());
        assert!(Client::from_url("https://mattermost.example/hooks/token#secret",false).is_err());
    }

    #[test]
    fn payload_is_bounded_without_extra_fields(){
        let body=payload(&"x".repeat(MAX_TEXT_CHARS+10));
        assert_eq!(body.as_object().unwrap().len(),1);
        assert_eq!(body["text"].as_str().unwrap().chars().count(),MAX_TEXT_CHARS);
    }

    #[test]
    fn test_client_may_target_loopback_http(){
        assert!(Client::test_url("http://127.0.0.1:12345/hooks/test").is_ok());
    }
}
