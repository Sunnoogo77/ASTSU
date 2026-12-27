-- Données fictives. Ces mots de passe n'ont de sens que dans le lab.
CREATE DATABASE boutique CHARACTER SET utf8mb4;
USE boutique;

CREATE TABLE produits (
    id INT AUTO_INCREMENT PRIMARY KEY,
    nom VARCHAR(80) NOT NULL,
    prix DECIMAL(8, 2) NOT NULL
);
CREATE TABLE commandes (
    id INT AUTO_INCREMENT PRIMARY KEY,
    produit_id INT NOT NULL,
    client VARCHAR(80) NOT NULL,
    creee_le TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (produit_id) REFERENCES produits (id)
);
INSERT INTO produits (nom, prix) VALUES
    ('Clavier mécanique', 89.90),
    ('Écran 27 pouces', 249.00),
    ('Webcam HD', 45.50);

-- Chaque compte ne peut faire que ce dont il a besoin.
CREATE USER 'api'@'%' IDENTIFIED BY 'lab-api';
GRANT SELECT, INSERT ON boutique.* TO 'api'@'%';
CREATE USER 'sauvegarde'@'%' IDENTIFIED BY 'lab-sauvegarde';
GRANT SELECT, LOCK TABLES ON boutique.* TO 'sauvegarde'@'%';
