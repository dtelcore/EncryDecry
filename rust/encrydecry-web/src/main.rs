mod cipher;
mod lab;
mod render;

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Form, Multipart, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use cookie::Cookie;
use hmac::{Hmac, Mac};
use minijinja::Environment;
use serde::Serialize;
use sha2::Sha256;

use crate::lab::{blank_hybrid, blank_rsa, blank_system, handle_hybrid, handle_rsa, handle_system, system_too_large, HybridForm, RsaForm, SystemForm};

const MAX_BODY: usize = 32 * 1024 * 1024;
const STORE_LIMIT: usize = 32;

type HmacSha256 = Hmac<Sha256>;

struct App {
    secret: String,
    env: Environment<'static>,
    rsa: Mutex<Store<RsaForm>>,
    hybrid: Mutex<Store<HybridForm>>,
    system: Mutex<Store<SystemForm>>,
}

struct Store<T> {
    items: HashMap<String, T>,
    order: VecDeque<String>,
}

impl<T> Store<T> {
    fn new() -> Self {
        Self { items: HashMap::new(), order: VecDeque::new() }
    }

    fn get(&mut self, id: &str, blank: impl Fn() -> T) -> T
    where
        T: Clone,
    {
        self.items.entry(id.to_string()).or_insert_with(blank).clone()
    }

    fn put(&mut self, id: &str, value: T) {
        if self.items.contains_key(id) {
            self.order.retain(|item| item != id);
        }
        self.items.insert(id.to_string(), value);
        self.order.push_back(id.to_string());
        while self.order.len() > STORE_LIMIT {
            if let Some(old) = self.order.pop_front() {
                self.items.remove(&old);
            }
        }
    }
}

#[tokio::main]
async fn main() {
    let secret = std::env::var("ENCRYDECRY_SECRET").unwrap_or_else(|_| "encrydecry-lab".to_string());
    let app = Arc::new(App {
        secret,
        env: render::environment(),
        rsa: Mutex::new(Store::new()),
        hybrid: Mutex::new(Store::new()),
        system: Mutex::new(Store::new()),
    });
    let router = Router::new()
        .route("/", get(home))
        .route("/rsa", get(rsa_get).post(rsa_post))
        .route("/hybrid", get(hybrid_get).post(hybrid_post))
        .route("/system", get(system_get).post(system_post))
        .route("/static/style.css", get(style))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(app);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:5000").await.expect("bind 127.0.0.1:5000");
    println!("EncryDecry lab at http://127.0.0.1:5000");
    axum::serve(listener, router).await.expect("server");
}

async fn home() -> Response {
    Response::builder().status(StatusCode::FOUND).header(header::LOCATION, "/rsa").body(Body::empty()).expect("redirect")
}

async fn style() -> Response {
    ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], render::STYLE).into_response()
}

async fn rsa_get(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    let (id, cookie) = session(&app, &headers);
    let form = app.rsa.lock().expect("rsa").get(&id, blank_rsa);
    page(&app, "rsa.html", &form, cookie)
}

async fn rsa_post(State(app): State<Arc<App>>, headers: HeaderMap, Form(fields): Form<HashMap<String, String>>) -> Response {
    if too_big(&headers) {
        return too_large_response(&app, &headers);
    }
    let (id, cookie) = session(&app, &headers);
    let current = app.rsa.lock().expect("rsa").get(&id, blank_rsa);
    let next = handle_rsa(&fields, &current);
    app.rsa.lock().expect("rsa").put(&id, next.clone());
    page(&app, "rsa.html", &next, cookie)
}

async fn hybrid_get(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    let (id, cookie) = session(&app, &headers);
    let form = app.hybrid.lock().expect("hybrid").get(&id, blank_hybrid);
    hybrid_response(&app, form, cookie)
}

async fn hybrid_post(State(app): State<Arc<App>>, headers: HeaderMap, Form(fields): Form<HashMap<String, String>>) -> Response {
    if too_big(&headers) {
        return too_large_response(&app, &headers);
    }
    let (id, cookie) = session(&app, &headers);
    let current = app.hybrid.lock().expect("hybrid").get(&id, blank_hybrid);
    let next = handle_hybrid(&fields, &current);
    app.hybrid.lock().expect("hybrid").put(&id, next.clone());
    hybrid_response(&app, next, cookie)
}

fn hybrid_response(app: &App, form: HybridForm, cookie: Option<String>) -> Response {
    let mut view = serde_json::to_value(&form).unwrap_or_default();
    if let Some(report) = view.get("report") {
        if report.get("readable").and_then(|item| item.as_bool()) != Some(true) {
            view["report"] = serde_json::Value::Null;
        }
    }
    page_value(app, "hybrid.html", view, cookie)
}

async fn system_get(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    let (id, cookie) = session(&app, &headers);
    let form = app.system.lock().expect("system").get(&id, blank_system);
    page(&app, "system.html", &form, cookie)
}

async fn system_post(State(app): State<Arc<App>>, headers: HeaderMap, multipart: Multipart) -> Response {
    if too_big(&headers) {
        return too_large_response(&app, &headers);
    }
    let (id, cookie) = session(&app, &headers);
    let (fields, plain, sealed) = match read_multipart(multipart).await {
        Ok(parts) => parts,
        Err(message) => {
            let mut form = app.system.lock().expect("system").get(&id, blank_system);
            form.result = message;
            form.result_ok = Some(false);
            app.system.lock().expect("system").put(&id, form.clone());
            return page(&app, "system.html", &form, cookie);
        }
    };
    let current = app.system.lock().expect("system").get(&id, blank_system);
    let (next, download) = handle_system(
        &fields,
        plain.as_ref().map(|(name, bytes)| (name.as_str(), bytes.as_slice())),
        sealed.as_ref().map(|(name, bytes)| (name.as_str(), bytes.as_slice())),
        &current,
    );
    app.system.lock().expect("system").put(&id, next.clone());
    if let Some(download) = download {
        return download_response(download, cookie);
    }
    page(&app, "system.html", &next, cookie)
}

fn too_large_response(app: &App, headers: &HeaderMap) -> Response {
    let (id, cookie) = session(app, headers);
    let current = app.system.lock().expect("system").get(&id, blank_system);
    let next = system_too_large(&current);
    app.system.lock().expect("system").put(&id, next.clone());
    let mut response = page(app, "system.html", &next, cookie);
    *response.status_mut() = StatusCode::PAYLOAD_TOO_LARGE;
    response
}

fn page<T: Serialize>(app: &App, template: &str, form: &T, cookie: Option<String>) -> Response {
    let value = serde_json::to_value(form).unwrap_or_default();
    page_value(app, template, value, cookie)
}

fn page_value(app: &App, template: &str, mut value: serde_json::Value, cookie: Option<String>) -> Response {
    if let Some(object) = value.as_object_mut() {
        object.insert("page".to_string(), serde_json::Value::String(template.trim_end_matches(".html").to_string()));
    }
    let body = render::render(&app.env, template, value);
    html(body, cookie, StatusCode::OK)
}

fn download_response(download: lab::Download, cookie: Option<String>) -> Response {
    let mut response = Response::builder()
        .header(header::CONTENT_TYPE, download.mime)
        .header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"{}\"", download.name))
        .body(Body::from(download.body))
        .expect("download");
    if let Some(cookie) = cookie {
        response.headers_mut().insert(header::SET_COOKIE, cookie.parse().expect("cookie"));
    }
    response
}

fn html(body: String, cookie: Option<String>, status: StatusCode) -> Response {
    let mut response = (status, [(header::CONTENT_TYPE, "text/html; charset=utf-8")], body).into_response();
    if let Some(cookie) = cookie {
        response.headers_mut().insert(header::SET_COOKIE, cookie.parse().expect("cookie"));
    }
    response
}

fn session(app: &App, headers: &HeaderMap) -> (String, Option<String>) {
    if let Some(id) = cookie_id(headers, &app.secret) {
        return (id, None);
    }
    let id = new_id();
    let cookie = sign_cookie(&id, &app.secret);
    (id, Some(cookie))
}

fn cookie_id(headers: &HeaderMap, secret: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for piece in raw.split(';') {
        let piece = piece.trim();
        let Some(value) = piece.strip_prefix("lab=") else { continue };
        let (id, sig) = value.split_once('.')?;
        if id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_hexdigit()) && verify(secret, id, sig) {
            return Some(id.to_string());
        }
    }
    None
}

fn sign_cookie(id: &str, secret: &str) -> String {
    let sig = mac(secret, id);
    let mut cookie = Cookie::new("lab", format!("{id}.{sig}"));
    cookie.set_path("/");
    cookie.set_http_only(true);
    cookie.set_same_site(cookie::SameSite::Lax);
    cookie.to_string()
}

fn verify(secret: &str, id: &str, sig: &str) -> bool {
    let expect = mac(secret, id);
    if expect.len() != sig.len() {
        return false;
    }
    subtle::ConstantTimeEq::ct_eq(expect.as_bytes(), sig.as_bytes()).into()
}

fn mac(secret: &str, id: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac");
    mac.update(id.as_bytes());
    hex_encode(&mac.finalize().into_bytes())
}

fn new_id() -> String {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).expect("random");
    hex_encode(&bytes)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0xf) as usize] as char);
    }
    out
}

fn too_big(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
        .is_some_and(|len| len > MAX_BODY)
}

async fn read_multipart(mut multipart: Multipart) -> Result<(HashMap<String, String>, Option<(String, Vec<u8>)>, Option<(String, Vec<u8>)>), String> {
    let mut fields = HashMap::new();
    let mut plain = None;
    let mut sealed = None;
    while let Some(field) = multipart.next_field().await.map_err(|_| "That upload could not be read.".to_string())? {
        let name = field.name().unwrap_or("").to_string();
        if name == "plain_file" || name == "sealed_file" {
            let filename = field.file_name().unwrap_or("").to_string();
            let bytes = field.bytes().await.map_err(|_| "That upload could not be read.".to_string())?.to_vec();
            let slot = (filename, bytes);
            if name == "plain_file" {
                plain = Some(slot);
            } else {
                sealed = Some(slot);
            }
        } else {
            let text = field.text().await.map_err(|_| "That upload could not be read.".to_string())?;
            fields.insert(name, text);
        }
    }
    Ok((fields, plain, sealed))
}
