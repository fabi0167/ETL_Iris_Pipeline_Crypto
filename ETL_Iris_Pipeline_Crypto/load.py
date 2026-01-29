# load.py
from __future__ import annotations

import json
from pathlib import Path

import mysql.connector
from pyspark.sql import DataFrame

from security import get_key_from_env, aes_gcm_encrypt


# ---------- helpers ----------

def ensure_dir(dir_path: Path) -> None:
    dir_path.mkdir(parents=True, exist_ok=True)


def transformed_filename(original_name: str) -> str:
    return f"transformed_{original_name}"


# ---------- CSV load (plaintext) ----------

def load_to_csv(df: DataFrame, output_dir: Path, original_filename: str) -> Path:
    """
    Save transformed data as a SINGLE CSV file in Output_dir, overwriting each run.
    Uses pandas for Windows compatibility.
    """
    ensure_dir(output_dir)

    out_name = transformed_filename(original_filename)
    final_path = output_dir / out_name

    pdf = df.toPandas()
    pdf.to_csv(final_path, index=False)

    return final_path


# ---------- CSV load (encrypted) ----------

def load_to_csv_encrypted(df: DataFrame, output_dir: Path, original_filename: str) -> Path:
    """
    Writes an encrypted JSON file containing AES-GCM nonce + ciphertext.
    Output: transformed_<name>.gcm.json
    """
    ensure_dir(output_dir)
    key = get_key_from_env("CRYPTO_KEY_B64")

    # Spark DF -> CSV bytes
    pdf = df.toPandas()
    csv_bytes = pdf.to_csv(index=False).encode("utf-8")

    enc = aes_gcm_encrypt(csv_bytes, key)

    out_name = transformed_filename(original_filename) + ".gcm.json"
    final_path = output_dir / out_name

    payload = {"nonce_b64": enc.nonce_b64, "ciphertext_b64": enc.ciphertext_b64}
    final_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    return final_path


# ---------- MySQL load (plaintext) ----------

def load_to_mysql(
    df: DataFrame,
    host: str,
    user: str,
    password: str,
    database: str,
    table: str,
    port: int = 3306,
) -> None:
    """
    Loads transformed data into MySQL (PLAINTEXT).
    - Creates database if missing
    - Drops & recreates table each run
    - Inserts all rows
    """
    pdf = df.toPandas()

    conn = mysql.connector.connect(host=host, user=user, password=password, port=port)
    conn.autocommit = True
    cur = conn.cursor()

    cur.execute(f"CREATE DATABASE IF NOT EXISTS `{database}`")
    cur.execute(f"USE `{database}`")

    cur.execute(f"DROP TABLE IF EXISTS `{table}`")
    cur.execute(
        f"""
        CREATE TABLE `{table}` (
            sepal_length DOUBLE,
            sepal_width DOUBLE,
            petal_length DOUBLE,
            petal_width DOUBLE,
            species VARCHAR(64)
        )
        """
    )

    insert_sql = f"""
        INSERT INTO `{table}`
        (sepal_length, sepal_width, petal_length, petal_width, species)
        VALUES (%s, %s, %s, %s, %s)
    """
    cur.executemany(insert_sql, pdf.itertuples(index=False, name=None))

    cur.close()
    conn.close()


# ---------- MySQL load (encrypted) ----------

def load_to_mysql_encrypted(
    df: DataFrame,
    host: str,
    user: str,
    password: str,
    database: str,
    table: str,
    port: int = 3306,
) -> None:
    """
    Loads transformed data into MySQL (ENCRYPTED per row using AES-GCM).
    Table schema stores ONLY nonce + ciphertext (no plaintext columns).
    Overwrites table each run.
    """
    key = get_key_from_env("CRYPTO_KEY_B64")
    pdf = df.toPandas()

    conn = mysql.connector.connect(host=host, user=user, password=password, port=port)
    conn.autocommit = True
    cur = conn.cursor()

    cur.execute(f"CREATE DATABASE IF NOT EXISTS `{database}`")
    cur.execute(f"USE `{database}`")

    cur.execute(f"DROP TABLE IF EXISTS `{table}`")
    cur.execute(
        f"""
        CREATE TABLE `{table}` (
            id INT AUTO_INCREMENT PRIMARY KEY,
            nonce_b64 TEXT NOT NULL,
            ciphertext_b64 LONGTEXT NOT NULL
        )
        """
    )

    rows = []
    for row in pdf.to_dict(orient="records"):
        plaintext = json.dumps(row).encode("utf-8")
        enc = aes_gcm_encrypt(plaintext, key)
        rows.append((enc.nonce_b64, enc.ciphertext_b64))

    cur.executemany(
        f"INSERT INTO `{table}` (nonce_b64, ciphertext_b64) VALUES (%s, %s)",
        rows,
    )

    cur.close()
    conn.close()
