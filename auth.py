from flask import Blueprint, current_app, flash, redirect, render_template, request, url_for
from flask_security import login_required
from flask_login import login_user, logout_user
from werkzeug.security import check_password_hash, generate_password_hash

from . import db, user_datastore
from .models import User

auth = Blueprint("auth", __name__, url_prefix="/security")


@auth.route("/login")
def login():
    return render_template("segurity/login.html")


@auth.route("/login", methods=["POST"])
def login_post():
    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")
    remember = True if request.form.get("remember") else False

    user = User.query.filter_by(email=email).first()

    if not user or not check_password_hash(user.password, password):
        current_app.logger.warning(
            "Intento de login fallido | email=%s | ip=%s",
            email,
            request.remote_addr,
        )
        flash("El email o la contrasena son incorrectos")
        return redirect(url_for("auth.login"))

    login_user(user, remember=remember)
    current_app.logger.info(
        "Login exitoso | user_id=%s | email=%s | ip=%s",
        user.id,
        user.email,
        request.remote_addr,
    )

    return redirect(url_for("main.profile"))


@auth.route("/register")
def register():
    return render_template("segurity/register.html")


@auth.route("/register", methods=["POST"])
def register_post():
    email = request.form.get("email", "").strip().lower()
    name = request.form.get("name", "").strip()
    password = request.form.get("password", "")

    user = User.query.filter_by(email=email).first()

    if user:
        flash("Ese correo electronico ya existe")
        return redirect(url_for("auth.register"))

    new_user = user_datastore.create_user(
        name=name,
        email=email,
        password=generate_password_hash(password, method="pbkdf2:sha256"),
    )
    user_datastore.add_role_to_user(new_user, "end-user")
    db.session.commit()

    current_app.logger.info(
        "Registro de nuevo usuario | user_id=%s | email=%s | nombre=%s",
        new_user.id,
        new_user.email,
        new_user.name,
    )

    flash("Usuario registrado correctamente. Ahora puedes iniciar sesion")
    return redirect(url_for("auth.login"))


@auth.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("main.index"))
