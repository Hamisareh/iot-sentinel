Notebook map
Notebook	What it does
01_dataset_exploration	Finds the 23 conn.log.labeled files, inspects the Zeek format and checks that every capture has the same structure.
02_data_parsing_cleaning	Builds the parser and the cleaning function, converts the 23 captures into 3,268 Parquet files (325,309,946 flows) and validates the result.
03_create_sample	Builds the stratified sample (2,002,850 flows) with a sample_weight that restores the real counts.
04_mongodb_benchmark	Loads the sample in MongoDB, measures the effect of indexes and runs 8 aggregation queries.
05_eda_full_dataset	Exploratory analysis of the full dataset: classes, missing values, feature distributions, scenarios.
05b_graph_data_analysis	Analyses the aggregated source-to-destination edges and the per-device statistics used to design the graph.
06_ml_training	Random Forest, evaluation on unseen captures, diagnosis of the benign-class problem, comparison of protocols.
07_label_audit	Audit of label consistency on the full dataset (exact counts, no sampling).

Suggested reading order: 01 -> 02 -> 03 -> 04 -> 05b -> 05 -> 06 -> 07.
