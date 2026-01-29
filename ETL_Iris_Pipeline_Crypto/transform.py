# transform.py
from __future__ import annotations

from pathlib import Path
from pyspark.sql import SparkSession, DataFrame
from pyspark.sql.functions import col


COLUMNS = ["sepal_length", "sepal_width", "petal_length", "petal_width", "species"]


def transform_iris_setosa(input_csv_path: Path) -> DataFrame:
    """
    Reads iris.csv with PySpark and returns only rows where species == 'Iris-setosa'.

   
    The source iris.csv has no header row, so we assign column names manually.
    We infer schema so numeric columns become numeric types (double) automatically.
    """
    spark = (
        SparkSession.builder
        .appName("ETL_Iris_Transform")
        .getOrCreate()
    )

    # Read CSV (no header in source file)
    df = (
        spark.read
        .option("header", "false")
        .option("inferSchema", "true")
        .csv(str(input_csv_path))
        .toDF(*COLUMNS)
    )

    # Filter to only Iris-setosa
    setosa_df = df.filter(col("species") == "Iris-setosa")

    return setosa_df
