# Exposure, stage 1. Only the Python 3.12 standard library: nothing is fetched at run time.
FROM python:3.12-alpine

ENV PYTHONUNBUFFERED=1 \
    PORT=8080 \
    EXPOSURE_DATA=/data

WORKDIR /app
COPY exposure ./exposure
RUN python -m compileall -q exposure && mkdir -p /data

EXPOSE 8080
CMD ["python", "-m", "exposure"]
