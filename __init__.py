import logging
import os

from flask import Flask
from flask_admin import Admin
from flask_admin.contrib.sqla import ModelView
from flask_security import SQLAlchemyUserDatastore, Security
from flask_sqlalchemy import SQLAlchemy
from werkzeug.exceptions import HTTPException
from werkzeug.security import generate_password_hash

db = SQLAlchemy()

from .models import Role, User

user_datastore = SQLAlchemyUserDatastore(db, User, Role)


def configure_logging(app: Flask) -> None:
    logs_dir = os.path.join(app.root_path, "logs")
    os.makedirs(logs_dir, exist_ok=True)
    log_file = os.path.join(logs_dir, "app.log")

    formatter = logging.Formatter(
        "%(asctime)s | %(levelname)s | %(name)s | %(message)s"
    )
    file_handler = logging.FileHandler(log_file, encoding="utf-8")
    file_handler.setFormatter(formatter)
    file_handler.setLevel(logging.INFO)

    app.logger.handlers.clear()
    app.logger.addHandler(file_handler)
    app.logger.setLevel(logging.INFO)
    app.logger.propagate = False


def create_app():
    app = Flask(__name__)

    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
    app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", os.urandom(24))
    app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get(
        "DATABASE_URL", "mysql+pymysql://root:@localhost/flasksegurity"
    )
    app.config["SECURITY_PASSWORD_HASH"] = "pbkdf2_sha512"
    app.config["SECURITY_PASSWORD_SALT"] = "thisissecretsalt"

    configure_logging(app)
    app.logger.info("Inicio de la aplicacion")

    db.init_app(app)
    Security(app, user_datastore)

    with app.app_context():
        db.create_all()

        user_datastore.find_or_create_role(name="admin", description="Administrator")
        user_datastore.find_or_create_role(name="end-user", description="End user")

        encrypted_password = generate_password_hash("password", method="pbkdf2:sha256")
        if not user_datastore.find_user(email="juan@example.com"):
            user_datastore.create_user(
                name="Juan Perez",
                email="juan@example.com",
                password=encrypted_password,
            )
        if not user_datastore.find_user(email="admin@example.com"):
            user_datastore.create_user(
                name="Ismael Garcia",
                email="admin@example.com",
                password=encrypted_password,
            )
        db.session.commit()

        user_datastore.add_role_to_user(
            user_datastore.find_user(email="juan@example.com"), "end-user"
        )
        user_datastore.add_role_to_user(
            user_datastore.find_user(email="admin@example.com"), "admin"
        )
        db.session.commit()

    admin = Admin(app)
    admin.add_view(ModelView(User, db.session))
    admin.add_view(ModelView(Role, db.session))

    from .auth import auth as auth_blueprint

    app.register_blueprint(auth_blueprint)

    from .main import main as main_blueprint

    app.register_blueprint(main_blueprint)

    @app.errorhandler(Exception)
    def handle_unexpected_error(error):
        if isinstance(error, HTTPException):
            return error
        app.logger.exception("Error no controlado: %s", str(error))
        return "Ocurrio un error interno. Revisa logs/app.log", 500

    return app
