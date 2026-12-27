//! Local-base CGI client for `/cgi-bin/devm_request.cgi` requests 107
//! (`loginPassword` auth) and 108 (`vianaID + cert` registration).
//!
//! Post-SIP-REGISTER step: see `docs/PROTOCOL.md`.
//! This is what makes the pair *stick*: 108 plants our `viana_id` + `cert`
//! into the base's `securitysettings.db.baseinfo` so future VIANA-cloud
//! kicks from us are recognised as a known terminal.
//!
//! Wire shape:
//!   * URL: `https://<base_ip>/cgi-bin/devm_request.cgi`
//!   * TLS: the base ships a self-signed cert; we accept any cert (LAN-only
//!     traffic, MAC-bound, the threat model is "anyone with LAN access can
//!     replay anyway").
//!   * Method: POST
//!   * Content-Type: `application/x-www-form-urlencoded`
//!   * Body: `sipnum=<MAC>@<localKikiIdID>&request={"request":<code>,"inHouse":true,"data":{...}}`
//!   * Response: JSON with at minimum `{"result":<int>}` plus request-specific fields.

use serde::{Deserialize, Serialize};
use serde_json::json;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;
use tracing::info;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_NO_WRAP;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

#[allow(async_fn_in_trait)]
pub trait CgiClient {
    fn base_ip(&self) -> Ipv4Addr;
    fn synthetic_mac(&self) -> &str;
    fn local_kiki_id(&self) -> &str;

    fn http(&self) -> &reqwest::Client;

    fn url(&self) -> String {
        format!("https://{}/cgi-bin/other_endpoint.cgi", self.base_ip())
    }

/// Build `sipnum=<MAC>` for initial registration (no `@<sessionID>`).
    fn sipnum_no_kiki(&self) -> String {
        self.synthetic_mac().to_owned()
    }

    /// Build `sipnum=<MAC>@<sessionID>` using the local kiki from registration.
    fn sipnum(&self) -> String {
        format!("{}@{}", self.synthetic_mac(), self.local_kiki_id())
    }

    /// Send a CGI request with the given numeric code and JSON `data`
    /// payload. Returns the decoded JSON response.
    ///
    /// Body shape matches the captured Galaxy bytes (`z2.1/b$a.smali`
    /// ~line 2050-2266):
    ///   * Content-Type: `application/json` (yes — even though the body
    ///     is `key=value&key=value` form-style; Panasonic's CGI is picky
    ///     and any other CT path apparently routes to the "empty ack"
    ///     codepath).
    ///   * Accept: `application/json`.
    ///   * Body literally: `sipnum=<MAC>&request=<RAW-JSON>` with NO
    ///     URL-encoding of the JSON's `{`, `}`, `:`, `,` etc.
    ///   * The JSON is `JSONObject.toString(4)` — pretty-printed with
    ///     4-space indent. We replicate via `serde_json::to_string_pretty`,
    ///     which uses 2-space indent — close enough; the base accepts both
    ///     for 107 but we'll verify on 108.
    async fn send(&self, code: u32, data: serde_json::Value) -> reqwest::Result<serde_json::Value> {
        self.send_with_sipnum(self.sipnum(), code, data).await
    }

    /// Same as [`Self::send`], but omits `@<sessionID>` in `sipnum` for
    /// initial registration.
    async fn send_no_kiki(
        &self,
        code: u32,
        data: serde_json::Value,
    ) -> reqwest::Result<serde_json::Value> {
        self.send_with_sipnum(self.sipnum_no_kiki(), code, data)
            .await
    }

    async fn send_with_sipnum(
        &self,
        sipnum: String,
        code: u32,
        data: serde_json::Value,
    ) -> reqwest::Result<serde_json::Value> {
        let request_obj = json!({
            "request": code,
            "inHouse": true,
            "data": data,
        });
        let request_json = serde_json::to_string_pretty(&request_obj)
            .unwrap_or_else(|_| request_obj.to_string());
        let body = format!("sipnum={sipnum}&request={request_json}");
        info!(code, body, "LocalCGI Body");
        let resp = self
            .http()
            .post(self.url())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(reqwest::header::ACCEPT, "application/json")
            .body(body)
            .send()
            .await?
            .error_for_status()?;
        let value: serde_json::Value = resp.json().await?;
        info!(cgi_code = code, response = %value, "LocalCGI Response");
        Ok(value)
    }
}

#[derive(Debug, Clone)]
pub struct LocalCgiClient {
    base_ip: Ipv4Addr,
    synthetic_mac: String,
    local_kiki_id: String,
    http: reqwest::Client,
}

impl LocalCgiClient {
    pub fn new(base_ip: Ipv4Addr, synthetic_mac: String, local_kiki_id: String) -> reqwest::Result<Self> {
        let local_addr = crate::vianaip::resolve_local_ip_for(Some(base_ip)).map(IpAddr::from);
        let http = reqwest::Client::builder()
            .user_agent("Panasonic_\u{ff84}\u{ff9e}\u{ff71}\u{ff8e}\u{ff9d}\u{ff7a}\u{ff88}\u{ff78}\u{ff84}/6.7")
            .local_address(local_addr)
            .timeout(REQUEST_TIMEOUT)
            .danger_accept_invalid_certs(true)
            .build()?;
        Ok(Self {
            base_ip,
            synthetic_mac,
            local_kiki_id,
            http,
        })
    }



    /// Request 107 / 0x6b — submit the user's base login password (the one
    /// they set on the base's own menu). Authenticates
    /// the bridge to the base for the upcoming 108 call.
    pub async fn login(&self, login_password: &str) -> reqwest::Result<LoginResponse> {
        let value = self
            .send(107, json!({ "loginPassword": login_password }))
            .await?;
        Ok(serde_json::from_value(value).unwrap_or_default())
    }   

    /// Request 108 / 0x6c — plant our `viana_id` + `cert` into the base's
    /// `baseinfo` row. After this succeeds, the base recognises future
    /// VIANA-cloud kicks from us as a known terminal.
    ///
    /// `viana_id` is our 16-digit decimal device id (recovered from
    /// `kiki.dat`); `cert` is the matching certificate. Both come out of
    /// the mint flow; see `viana_protocol::mint`.
    ///
    /// Official-app behaviour:
    ///   1. POST 108 with `{vianaID, cert}` only ("type=0", no auth fields).
    ///      Base returns `{"detail":"","result":0}` — empty ack.
    ///   2. POST 108 with `{vianaID, cert, authVersion:1, authID}`
    ///      ("type=1"). First attempt comes back empty too (logged as
    ///      `### error!` in the app).
    ///   3. After ~500ms the app re-posts the type=1 body; second attempt
    ///      returns `data.vianaID` + `data.cert`.
    /// A single type=1 with no priming type=0 and no retry just gets the
    /// empty ack forever — which is what we were seeing.
    pub async fn register(
        &self,
        our_viana_id: &str,
        our_cert: &str,
        auth_id: Option<&str>,
    ) -> reqwest::Result<RegisterResponse> {
        // type=0: vianaID + cert only. Primes the base.
        let body_priming = json!({
            "vianaID": our_viana_id,
            "cert": our_cert,
        });
        let _ = self.send_no_kiki(108, body_priming).await?;
        tokio::time::sleep(Duration::from_millis(22)).await;

        // type=1: full body with auth fields when caller asked for them.
        let mut body_auth = json!({
            "vianaID": our_viana_id,
            "cert": our_cert,
        });
        if let Some(aid) = auth_id {
            body_auth["authVersion"] = json!(1);
            body_auth["authID"] = json!(aid);
        }

        let first = self.send(108, body_auth.clone()).await?;
        let first_parsed: RegisterResponse =
            serde_json::from_value(first).unwrap_or_default();
        if first_parsed.base_viana_id().is_some() {
            return Ok(first_parsed);
        }

        // Galaxy waits ~510ms before the retry; match that.
        info!("CGI 108 type=1 first attempt returned no vianaID — retrying after 510ms");
        tokio::time::sleep(Duration::from_millis(510)).await;
        let second = self.send(108, body_auth).await?;
        Ok(serde_json::from_value(second).unwrap_or_default())
    }
}

#[derive(Debug, Clone)]
pub struct ReadResponseClient {
    base_ip: Ipv4Addr,
    synthetic_mac: String,
    local_kiki_id: String,
    http: reqwest::Client,
}

impl ReadResponseClient {
    pub fn new(base_ip: Ipv4Addr, synthetic_mac: String, local_kiki_id: String) -> reqwest::Result<Self> {
        let local_addr = crate::vianaip::resolve_local_ip_for(Some(base_ip)).map(IpAddr::from);
        let http = reqwest::Client::builder()
            .user_agent("Panasonic_\u{ff84}\u{ff9e}\u{ff71}\u{ff8e}\u{ff9d}\u{ff7a}\u{ff88}\u{ff78}\u{ff84}/6.7")
            .local_address(local_addr)
            .timeout(REQUEST_TIMEOUT)
            .danger_accept_invalid_certs(true)
            .build()?;
        Ok(Self {
            base_ip,
            synthetic_mac,
            local_kiki_id,
            http,
        })
    }

}

impl CgiClient for LocalCgiClient {

    fn base_ip(&self) -> Ipv4Addr {
        self.base_ip
    }

    fn synthetic_mac(&self) -> &str {
        &self.synthetic_mac
    }

    fn local_kiki_id(&self) -> &str {
        &self.local_kiki_id
    }

    fn http(&self) -> &reqwest::Client {
        &self.http
    }

    fn url(&self) -> String {
        format!("https://{}/cgi-bin/devm_request.cgi", self.base_ip)
    }
}

impl CgiClient for ReadResponseClient {


    fn base_ip(&self) -> Ipv4Addr {
        self.base_ip
    }

    fn synthetic_mac(&self) -> &str {
        &self.synthetic_mac
    }

    fn local_kiki_id(&self) -> &str {
        &self.local_kiki_id
    }

    fn http(&self) -> &reqwest::Client {
        &self.http
    }

    fn url(&self) -> String {
        format!("https://{}/cgi-bin/devm_confirm_result.cgi", self.base_ip)
    }
}

/// Response from a `devm_request.cgi` + `devm_confirm_result.cgi` pair.
#[derive(Debug, Clone)]
pub struct DevmPairResult {
    pub request: serde_json::Value,
    pub confirm: serde_json::Value,
}

/// Payload for experimental port/stream-open `devm` requests (302 and 347).
#[derive(Debug, Clone, Serialize)]
pub struct OpenPortRequest {
    #[serde(rename = "authVersion")]
    pub auth_version: u32,
    #[serde(rename = "authID")]
    pub auth_id: String,
    #[serde(rename = "vianaID")]
    pub viana_id: String,
    pub cert: String,
    #[serde(rename = "deviceKind")]
    pub device_kind: u32,
    #[serde(rename = "deviceNo")]
    pub device_no: u32,
    #[serde(rename = "dispKind")]
    pub disp_kind: u32,
    #[serde(rename = "IPAddress")]
    pub ip_address: String,
    #[serde(rename = "videoPort")]
    pub video_port: u16,
    #[serde(rename = "soundPort")]
    pub sound_port: u16,
    #[serde(rename = "isMultiCamera")]
    pub is_multi_camera: bool,
    #[serde(rename = "cameraSpeed", skip_serializing_if = "Option::is_none")]
    pub camera_speed: Option<u32>,
}

/// High-level client abstracting both one-off `devm_request.cgi` calls and
/// `devm_request.cgi` + `devm_confirm_result.cgi` request/confirm pairs with a
/// caller-selectable delay.
#[derive(Debug, Clone)]
pub struct DevmClient {
    pub request: LocalCgiClient,
    pub confirm: ReadResponseClient,
}

impl DevmClient {
    pub fn new(base_ip: Ipv4Addr, synthetic_mac: String, local_kiki_id: String) -> reqwest::Result<Self> {
        Ok(Self {
            request: LocalCgiClient::new(base_ip, synthetic_mac.clone(), local_kiki_id.clone())?,
            confirm: ReadResponseClient::new(base_ip, synthetic_mac, local_kiki_id)?,
        })
    }

    /// One-off `devm_request.cgi` call.
    pub async fn request_only(
        &self,
        code: u32,
        data: serde_json::Value,
    ) -> reqwest::Result<serde_json::Value> {
        self.request.send(code, data).await
    }

    /// `devm_request.cgi` followed by `delay` and `devm_confirm_result.cgi`.
    pub async fn request_and_confirm(
        &self,
        code: u32,
        data: serde_json::Value,
        confirm_data: serde_json::Value,
        delay: Duration,
    ) -> reqwest::Result<DevmPairResult> {
        let req_resp = self.request.send(code, data).await?;
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        let confirm_resp = self.confirm.send(code, confirm_data).await?;
        Ok(DevmPairResult {
            request: req_resp,
            confirm: confirm_resp,
        })
    }

    /// Code 105: handset registration (request + confirm pair).
    pub async fn register_105(
        &self,
        time: &str,
        offset_utc: i32,
        delay: Duration,
    ) -> reqwest::Result<DevmPairResult> {
        let payload = json!({
            "dataInterfaceVer": 20350,
            "offsetUTC": offset_utc,
            "time": time,
        });
        self.request_and_confirm(105, payload.clone(), payload, delay).await
    }

    pub async fn register_108(
        &self,
        unique_id :  &str,
        local_pin :  [u8; 32],
    ) -> reqwest::Result<RegisterResponse> 
    {    

    /*let cert = local_pin
    .iter()
    .map(|b| format!("{:02x}", b))
    .collect::<String>();    */
    let cert = BASE64_NO_WRAP.encode(local_pin);


    let base = json!({ "vianaID": unique_id, "cert": cert });

    // type 0 priming
    let _ = self.request.send(108, base.clone()).await?;
    tokio::time::sleep(Duration::from_millis(22)).await;

    // type 1 with auth
    let auth = json!({
        "vianaID": unique_id,
        "cert": cert,
        "authVersion": 1,
        "authID": unique_id,
    });
    let _ = self.request.send(108, auth).await?;

    // poll until the base has a result
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let resp = self.confirm.send(108, json!({})).await?;
        let parsed: RegisterResponse = serde_json::from_value(resp).unwrap_or_default();
        if parsed.base_viana_id().is_some() {
            return Ok(parsed);
        }
    }

    Ok(RegisterResponse::default())
    }

    /// Code 702: pairing mode toggle (request + confirm pair).
    pub async fn pairing_mode_702(
        &self,
        pairing_mode: i32,
        delay: Duration,
    ) -> reqwest::Result<DevmPairResult> {
        self.request_and_confirm(702, json!({ "PairingMode": pairing_mode }), json!({}), delay)
            .await
    }

    /// Code 703: status query (request + confirm pair).
    pub async fn status_703(&self, delay: Duration) -> reqwest::Result<DevmPairResult> {
        self.request_and_confirm(703, json!({}), json!({}), delay).await
    }

    /// Code 708: registered devices and statuses (request + confirm pair).
    pub async fn registered_devices_708(&self, delay: Duration) -> reqwest::Result<DevmPairResult> {
        self.request_and_confirm(708, json!({}), json!({}), delay).await
    }

    /// Open-port / stream-setup codes (e.g. 4, 6, 201, 301, 302, 347), either
    /// as a one-off `devm_request` (`confirm_delay = None`) or a request/confirm
    /// pair (`confirm_delay = Some(delay)`).
    pub async fn open_port(
        &self,
        code: u32,
        req: &OpenPortRequest,
        confirm_delay: Option<Duration>,
    ) -> reqwest::Result<serde_json::Value> {
        let data = serde_json::to_value(req).unwrap_or_else(|_| json!({}));
        match confirm_delay {
            None => self.request_only(code, data).await,
            Some(delay) => {
                let res = self.request_and_confirm(code, data.clone(), data, delay).await?;
                Ok(res.confirm)
            }
        }
    }
}


/// Response shape for 107. The base reports `result=0` on success; non-zero
/// codes likely encode "wrong password" / "locked out". Other fields are
/// best-effort — capture didn't pin the schema fully.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LoginResponse {
    #[serde(default)]
    pub result: i32,
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// Response shape for 108. Returns the **base's** identity so the bridge
/// can persist it (this is the load-bearing field).
///
/// The official app parses `data.vianaID` / `data.cert` — i.e. the base
/// nests its reply under `data`. Older/different firmwares may put the
/// fields at the top level, so the accessors fall through both.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RegisterResponse {
    #[serde(default)]
    pub result: i32,
    #[serde(default)]
    pub data: serde_json::Value,
    #[serde(default, rename = "vianaID")]
    pub base_viana_id   _top: Option<String>,
    #[serde(default)]
    pub cert_top: Option<String>,
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

impl RegisterResponse {
    /// 16-digit decimal viana_id of the BASE. Looks at `data.vianaID`
    /// first, falls back to top-level `vianaID`.
    pub fn base_viana_id(&self) -> Option<String> {
        self.data
            .get("vianaID")
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .or_else(|| self.base_viana_id_top.clone())
    }

    /// Base's TLS certificate. Same fallback order as `base_viana_id`.
    pub fn cert(&self) -> Option<String> {
        self.data
            .get("cert")
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .or_else(|| self.cert_top.clone())
    }
}