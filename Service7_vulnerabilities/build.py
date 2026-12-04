from pybuilder.core import init, use_plugin, task
import py_compile

use_plugin("python.core")
use_plugin("python.install_dependencies")

name = "vulnerabilities-service"
version = "2.0.0"
summary = "Security Incident Management - Vulnerabilities Service"

default_task = "build_service"


@init
def initialize(project):
    project.depends_on("Flask")
    project.depends_on("Flask-JWT-Extended")
    project.depends_on("python-dotenv")
    project.depends_on("requests")
    project.depends_on("Werkzeug")


@task
def build_service(logger):
    py_compile.compile("app.py", doraise=True)
    py_compile.compile("database.py", doraise=True)
    logger.info("Vulnerabilities Service build completed successfully.")