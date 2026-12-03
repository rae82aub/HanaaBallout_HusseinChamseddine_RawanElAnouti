from pybuilder.core import use_plugin, init

use_plugin("python.core")

name = "service9_playbooks"
version = "1.0.0"
default_task = "compile_sources"


@init
def initialize(project):
    project.set_property("dir_source_main_python", ".")
    project.set_property("dir_source_unittest_python", "tests")

    project.depends_on("Flask")
    project.depends_on("Flask-JWT-Extended")
    project.depends_on("python-dotenv")
    project.depends_on("requests")
