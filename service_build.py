"""PyBuilder tasks shared by the three Hussein Chamseddine services."""

from pathlib import Path
from shutil import copy2, make_archive
from tempfile import TemporaryDirectory

from pybuilder.core import depends, task, use_plugin

use_plugin("core")


def configure(project, description, dependencies):
    project.summary = description
    for dependency in dependencies:
        project.depends_on(dependency)
    project.set_property("runtime_dependencies", dependencies)


def source_files(project):
    service = Path(project.basedir)
    sources = sorted(path for path in service.glob("*.py") if path.name != "build.py")
    for path in (service.parent / "common.py", service.parent / "service_errors.py", *sources):
        yield path, path.relative_to(service.parent)


@task
def build_service(project, logger):
    """Validate the original Python sources without importing the Flask app."""
    for source, relative in source_files(project):
        compile(source.read_bytes(), str(relative), "exec")
        logger.info("Validated %s", relative)


@task
@depends(build_service)
def package_service(project, logger):
    """Create a source archive with the service's normal launch layout."""
    service = Path(project.basedir)
    target = service / "target"
    bundle_name = f"{project.name}-{project.version}"
    target.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=target) as staging:
        stage = Path(staging) / bundle_name
        for source, relative in source_files(project):
            destination = stage / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            copy2(source, destination)

        dependencies = project.get_property("runtime_dependencies")
        (stage / "requirements.txt").write_text("\n".join(dependencies) + "\n", encoding="utf-8")
        archive = make_archive(str(target / bundle_name), "gztar", stage.parent, stage.name)
    logger.info("Created %s", archive)
