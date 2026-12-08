use minijinja::{Environment, Value};
use serde_json::Value as Json;

const BASE: &str = include_str!("../../../web/templates/base.html");
const RSA: &str = include_str!("../../../web/templates/rsa.html");
const HYBRID: &str = include_str!("../../../web/templates/hybrid.html");
const SYSTEM: &str = include_str!("../../../web/templates/system.html");

pub fn environment() -> Environment<'static> {
    let mut env = Environment::new();
    env.add_template("base.html", leak(prepare(BASE))).expect("base template");
    env.add_template("rsa.html", leak(prepare(RSA))).expect("rsa template");
    env.add_template("hybrid.html", leak(prepare(HYBRID))).expect("hybrid template");
    env.add_template("system.html", leak(prepare(SYSTEM))).expect("system template");
    env
}

pub fn render(env: &Environment<'_>, name: &str, context: Json) -> String {
    let template = env.get_template(name).expect("template");
    let value = Value::from_serialize(&context);
    template.render(value).unwrap_or_else(|err| format!("template error: {err}"))
}

fn leak(source: String) -> &'static str {
    Box::leak(source.into_boxed_str())
}

fn prepare(source: &str) -> String {
    source
        .replace("{{ url_for('static', filename='style.css') }}", "/static/style.css")
        .replace("{{ url_for('rsa') }}", "/rsa")
        .replace("{{ url_for('hybrid') }}", "/hybrid")
        .replace("{{ url_for('system') }}", "/system")
        .replace("result_ok is sameas true", "result_ok == true")
        .replace("result_ok is sameas false", "result_ok == false")
}

pub const STYLE: &str = include_str!("../../../web/static/style.css");
