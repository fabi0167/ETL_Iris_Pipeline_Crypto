# main.py
from __future__ import annotations

from pathlib import Path
from urllib.parse import urlparse

from extract import extract_with_requests
from transform import transform_iris_setosa
from load import (
    load_to_csv_encrypted,
    load_to_mysql_encrypted,
)
from visualize import (
    fetch_decrypted_table_as_df,
    make_plots,
)

IRIS_URL = "https://raw.githubusercontent.com/jbrownlee/Datasets/master/iris.csv"


def main() -> None:
    base_dir = Path(__file__).parent
    input_dir = base_dir / "Input_dir"
    output_dir = base_dir / "Output_dir"
    plots_dir = base_dir / "Plots"

    # -------- Extract --------
    downloaded = extract_with_requests(IRIS_URL, input_dir=input_dir)
    print(f"Downloaded file saved to: {downloaded}")

    # -------- Transform --------
    setosa_df = transform_iris_setosa(downloaded)
    print("Transformed rows (Iris-setosa):", setosa_df.count())
    setosa_df.show(5, truncate=False)

    original_filename = Path(urlparse(IRIS_URL).path).name

    # -------- Load (Encrypted CSV) --------
    enc_csv = load_to_csv_encrypted(
        setosa_df,
        output_dir=output_dir,
        original_filename=original_filename,
    )
    print(f"Encrypted CSV saved to: {enc_csv}")

    # -------- Load (Encrypted MySQL) --------
    load_to_mysql_encrypted(
        setosa_df,
        host="localhost",
        user="root",
        password="Ucw36fhn.",
        database="flora_crypto_db",
        table="iris_setosa_enc",
        port=3306,
    )
    print("Encrypted data loaded into MySQL")

    # -------- Decrypt + Visualize --------
    df = fetch_decrypted_table_as_df(
        host="localhost",
        user="root",
        password="Ucw36fhn.",
        database="flora_crypto_db",
        table="iris_setosa_enc",
        port=3306,
    )

    make_plots(df, plots_dir)
    print(f"Plots saved to: {plots_dir}")


if __name__ == "__main__":
    main()
