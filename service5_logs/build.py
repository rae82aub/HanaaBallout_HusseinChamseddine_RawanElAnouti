"""Sprint II PyBuilder configuration for Security Audit Logging."""

import sys
from pathlib import Path

from pybuilder.core import Author, init

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from service_build import build_service, configure, package_service

name = "service5-logs"
version = "2.0.0"
authors = [Author("Hussein Chamseddine", "")]
default_task = "package_service"


@init
def initialize(project):
    configure(project, "Security Audit Logging Flask service", ('Flask', 'Flask-JWT-Extended', 'python-dotenv'))
