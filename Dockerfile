FROM python:3.11-alpine as builder
RUN apk --update add bash nano g++
COPY ./requirements.txt /vampi/requirements.txt
WORKDIR /vampi
RUN pip install -r requirements.txt

# Build a fresh container, copying across files & compiled parts
FROM python:3.11-alpine
RUN addgroup -S vampi && adduser -S -G vampi vampi
COPY . /vampi
WORKDIR /vampi
COPY --from=builder /usr/local/lib /usr/local/lib
COPY --from=builder /usr/local/bin /usr/local/bin
RUN chown vampi:vampi /vampi/database
ENV vulnerable=1
ENV tokentimetolive=60
USER vampi

ENTRYPOINT ["python"]
CMD ["app.py"]