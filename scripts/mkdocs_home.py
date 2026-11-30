def on_files(files, /, *, config):
    """Treat the lowercase documentation readme as the site homepage."""
    homepage = files.get_file_from_path("readme.md")
    homepage.name = "index"
    homepage.dest_uri = "index.html"
