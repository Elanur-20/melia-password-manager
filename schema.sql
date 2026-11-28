-- MySQL schema for Melia Password Manager.
-- You can run this file manually, OR simply run `flask --app run init-db`
-- after creating the empty database (the app creates the same tables).

CREATE DATABASE IF NOT EXISTS melia
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE melia;

CREATE TABLE IF NOT EXISTS users (
    id            INT AUTO_INCREMENT PRIMARY KEY,
    username      VARCHAR(50)  NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,          -- scrypt hash, never the real password
    created_at    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS vault_entries (
    id                 INT AUTO_INCREMENT PRIMARY KEY,
    user_id            INT          NOT NULL,
    site               VARCHAR(255) NOT NULL,
    username           VARCHAR(255) NULL,
    encrypted_password TEXT         NOT NULL,     -- Fernet (AES) ciphertext
    created_at         DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at         DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX ix_vault_entries_user_id (user_id),
    CONSTRAINT fk_vault_entries_user
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
