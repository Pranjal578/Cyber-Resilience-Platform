"""
Flask application factory for the AI-Driven Cyber Resilience Platform.

Run with:
    flask --app api.app run --debug        (development)
    gunicorn "api.app:create_app()" -w 4  (production)
"""

import logging
from flask import Flask
from flask_cors import CORS

logger = logging.getLogger(__name__)


def create_app() -> Flask:
    """Application factory — creates and configures the Flask app."""
    app = Flask(__name__, static_folder="../frontend/.next/static", template_folder="../frontend")
    app.config.from_mapping(
        SECRET_KEY="dev-change-in-production",
        ES_HOST="http://localhost:9200",
        NEO4J_URI="bolt://localhost:7687",
        NEO4J_USER="neo4j",
        NEO4J_PASSWORD="password",
        MODEL_PATH="data/models/isolation_forest.joblib",
    )

    # Load overrides from .env (if present)
    try:
        import dotenv, os
        dotenv.load_dotenv()
        for key in ["SECRET_KEY", "ES_HOST", "NEO4J_URI", "NEO4J_USER", "NEO4J_PASSWORD"]:
            if os.environ.get(key):
                app.config[key] = os.environ[key]
    except ImportError:
        pass

    # CORS — allow Next.js dev server
    CORS(app, origins=["http://localhost:3000", "http://localhost:5000"])

    # Register blueprints
    from api.routes.health          import bp as health_bp
    from api.routes.detect          import bp as detect_bp
    from api.routes.respond         import bp as respond_bp
    from api.routes.graph           import bp as graph_bp
    from api.routes.assistant       import bp as assistant_bp
    from api.routes.metrics         import bp as metrics_bp
    from api.routes.vulnerabilities import bp as vuln_bp

    app.register_blueprint(health_bp)
    app.register_blueprint(detect_bp)
    app.register_blueprint(respond_bp)
    app.register_blueprint(graph_bp)
    app.register_blueprint(assistant_bp)
    app.register_blueprint(metrics_bp)
    app.register_blueprint(vuln_bp)

    # Global error handlers
    @app.errorhandler(404)
    def not_found(e):
        return {"error": "Not found", "status": 404}, 404

    @app.errorhandler(500)
    def server_error(e):
        logger.exception("Internal server error")
        return {"error": "Internal server error", "status": 500}, 500

    logger.info("CyberResilience Platform API started")
    return app


# Allow `python -m api.app` direct run
app = create_app()

if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
