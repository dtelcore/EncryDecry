"""Flask lab for the RSA cipher and the hybrid experiment."""

from __future__ import annotations

from pathlib import Path

from flask import Flask, redirect, render_template, request, session, url_for

from web.figures import decorate
from web.lab import (
    blank_rsa,
    handle_hybrid,
    handle_rsa,
    recall_hybrid,
    remember_hybrid,
)

_ROOT = Path(__file__).resolve().parent


def create_app() -> Flask:
    app = Flask(
        "web",
        template_folder=str(_ROOT / "templates"),
        static_folder=str(_ROOT / "static"),
    )
    app.secret_key = "encrydecry-lab"

    @app.get("/")
    def home():
        return redirect(url_for("rsa"))

    @app.route("/rsa", methods=["GET", "POST"])
    def rsa():
        state = session.get("rsa") or blank_rsa()
        if request.method == "POST":
            state = handle_rsa(request.form, state)
            session["rsa"] = state
        return render_template("rsa.html", page="rsa", **state)

    @app.route("/hybrid", methods=["GET", "POST"])
    def hybrid():
        state = recall_hybrid(session)
        if request.method == "POST":
            state = handle_hybrid(request.form, state)
            remember_hybrid(session, state)
        view = dict(state)
        view.setdefault("message", "")
        report = view.get("report")
        if report and report.get("readable"):
            view["report"] = decorate(report)
        elif report:
            view["report"] = None
        return render_template("hybrid.html", page="hybrid", **view)

    return app


def main() -> None:
    create_app().run(host="127.0.0.1", port=5000)
