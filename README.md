# TLS Handshake Simulator

A web app that simulates a full TLS-like cryptographic handshake in real time.
Built with Java, Spring Boot, and vanilla JS.

## What it demonstrates

- RSA-2048 key pair generation (server + client)
- Digital certificate signing with SHA256withRSA
- Certificate verification
- Diffie-Hellman-2048 key exchange
- AES-256-CBC session key derivation
- End-to-end message encryption and decryption

## Run with Docker (no install needed)

    docker run -p 8080:8080 ghcr.io/bach47-lab/tls-cryptography-tool:latest

Then open http://localhost:8080 in your browser.

## Run from source

    cd app
    mvn clean package -DskipTests
    java -jar target/tls-tool-0.0.1-SNAPSHOT.jar

Then open http://localhost:8080

## Build Docker image yourself

    cd app
    docker build -t tls-tool .
    docker run -p 8080:8080 tls-tool

## Tech stack

- Java 21
- Spring Boot 3
- Docker
- RSA, Diffie-Hellman, AES (Java Security API)

## Author

Bechir Sayadi - https://github.com/bach47-lab
