FROM python:3.12-alpine
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/app
RUN apk add --no-cache bash
COPY adkit-requirements.txt /requirements.txt
RUN pip install --no-cache-dir -r /requirements.txt
WORKDIR /app
COPY backend /app
COPY docker_config /forcad-docker
COPY docker_config/services/functions.sh /functions.sh
COPY docker_config/await_start.sh /await_start.sh
COPY docker_config/db_check.py /db_check.py
COPY docker_config/check_initialized.py /check_initialized.py
RUN chmod +x /forcad-docker/services/entrypoint.sh /forcad-docker/initializer/entrypoint.sh \
    /await_start.sh \
    && printf '\n\n@client_bp.route("/scoreboard/")\ndef get_training_scoreboard():\n    return jsonify(storage.game.construct_scoreboard())\n' >> /app/services/api/views.py
# Compatibility: expose the same public snapshot that upstream sends over Socket.IO.
