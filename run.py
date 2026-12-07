"""Entry point: build the app and serve it on localhost only."""

from app import create_app

app = create_app()


if __name__ == "__main__":
    # Binding to 127.0.0.1 (not 0.0.0.0) keeps the dev server off the network.
    app.run(host="127.0.0.1", port=5000)