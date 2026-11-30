def on_files(files, /, *, config):
    """Use the lowercase readmes as the site and section indexes."""
    for directory in ("", "hardened/"):
        homepage = files.get_file_from_path(f"{directory}readme.md")
        homepage.name = "index"
        homepage.dest_uri = f"{directory}index.html"
