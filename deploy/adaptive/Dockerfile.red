FROM python:3.11-slim
RUN useradd -m -u 1000 red
WORKDIR /lab
COPY lab_red.py /lab/runner.py
ENV PYTHONDONTWRITEBYTECODE=1 HOME=/tmp/home
USER red
ENTRYPOINT ["python", "-I", "/lab/runner.py"]
