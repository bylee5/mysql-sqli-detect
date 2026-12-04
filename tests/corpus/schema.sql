-- Schema for the corpus annotation (tests/corpus/annotate.sh).
-- The statements of the corpus run against it as user app (ALL ON shop.*).
CREATE DATABASE shop;
USE shop;

CREATE TABLE users (
  id INT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(64) NOT NULL,
  password VARCHAR(128) NOT NULL DEFAULT '',
  email VARCHAR(128),
  status TINYINT NOT NULL DEFAULT 1,
  deleted_at DATETIME NULL,
  last_login DATETIME NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  profile JSON NULL,
  KEY (username)
);

CREATE TABLE categories (
  id INT AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(64) NOT NULL,
  parent_id INT NULL
);

CREATE TABLE items (
  id INT AUTO_INCREMENT PRIMARY KEY,
  uuid BINARY(16) NULL,
  name VARCHAR(128) NOT NULL,
  price DECIMAL(10,2) NOT NULL DEFAULT 0,
  category_id INT NULL,
  description TEXT,
  stock INT NOT NULL DEFAULT 0,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE orders (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  item_id INT NOT NULL,
  qty INT NOT NULL DEFAULT 1,
  total DECIMAL(10,2) NOT NULL DEFAULT 0,
  status VARCHAR(16) NOT NULL DEFAULT 'NEW',
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  KEY (user_id)
);

CREATE TABLE comments (
  id INT AUTO_INCREMENT PRIMARY KEY,
  item_id INT NOT NULL,
  user_id INT NOT NULL,
  body TEXT,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE sessions (
  id VARCHAR(64) PRIMARY KEY,
  user_id INT NOT NULL,
  data TEXT,
  expires_at DATETIME NOT NULL
);

-- sysbench style table
CREATE TABLE sbtest1 (
  id INT AUTO_INCREMENT PRIMARY KEY,
  k INT NOT NULL DEFAULT 0,
  c CHAR(120) NOT NULL DEFAULT '',
  pad CHAR(60) NOT NULL DEFAULT '',
  KEY k_1 (k)
);

INSERT INTO users (username, password, email, profile) VALUES
  ('admin', SHA2('admin-pw', 256), 'admin@example.com', '{"role": "admin"}'),
  ('alice', SHA2('alice-pw', 256), 'alice@example.com', '{"role": "user"}'),
  ('bob', SHA2('bob-pw', 256), 'bob@example.com', NULL),
  ('O''Brien', SHA2('ob-pw', 256), 'ob@example.com', NULL);
INSERT INTO categories (name, parent_id) VALUES ('books', NULL), ('music', NULL), ('sf', 1);
INSERT INTO items (uuid, name, price, category_id, description, stock) VALUES
  (UUID_TO_BIN(UUID()), 'Dune', 9.99, 3, 'A desert planet', 10),
  (UUID_TO_BIN(UUID()), 'Abbey Road', 19.90, 2, 'Album', 3),
  (UUID_TO_BIN(UUID()), 'Neuromancer', 8.50, 3, 'Cyberpunk', 0);
INSERT INTO orders (user_id, item_id, qty, total, status) VALUES
  (2, 1, 1, 9.99, 'PAID'), (2, 2, 2, 39.80, 'NEW'), (3, 3, 1, 8.50, 'SHIPPED');
INSERT INTO comments (item_id, user_id, body) VALUES
  (1, 2, 'Great book'), (1, 3, 'he said '' OR ''1''=''1 lol'), (2, 2, 'union select is not a song');
INSERT INTO sessions VALUES ('s1', 2, '{}', NOW() + INTERVAL 1 DAY);
INSERT INTO sbtest1 (k, c, pad) VALUES (1, 'a', 'b'), (2, 'c', 'd'), (3, 'e', 'f');

CREATE USER app@'%' IDENTIFIED BY 'App#123';
GRANT ALL ON shop.* TO app@'%';
GRANT PROCESS ON *.* TO app@'%';
