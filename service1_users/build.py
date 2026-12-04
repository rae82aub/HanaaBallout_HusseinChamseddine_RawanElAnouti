from pybuilder.core import init, use_plugin, task
import py_compile

use_plugin("python.core")
use_plugin("python.install_dependencies")

name = "users-service"
version = "2.0.0"
summary = "Security Incident Management - Users Service"

default_task = "build_service"


@init
def initialize(project):
    project.depends_on("Flask")
    project.depends_on("Flask-JWT-Extended")
    project.depends_on("python-dotenv")
    project.depends_on("requests")
    project.depends_on("Werkzeug")
    project.depends_on("Flask-Limiter", "4.1.1")

@task
def build_service(logger):
    py_compile.compile("app.py", doraise=True)
    py_compile.compile("database.py", doraise=True)
    logger.info("Users Service build completed successfully.")