# Bybit Security Analysis

CAP5150, University of Central Florida

This repository accompanies the technical root cause analysis of the February 2025 Bybit theft. The Python model compares six security controls individually and in combination.

## Running the experiment

Python 3 is required. No external packages are needed.

```sh
python evaluate.py
```

The script writes `results.csv` in the same directory and prints the alert and block counts for each configuration.

## Experimental design

Ten scenario families are crossed with eight control availability profiles, producing 48 unauthorized and 32 authorized cases. Seven configurations produce 560 decision records. The first five controls can block transactions in the model; monitoring only raises alerts. An unavailable control does not enforce its rule.

The CSV contains the scenario family, authorization label (`malicious`: 1 for unauthorized, 0 for authorized), availability profile, control, alert and block decisions. Detection and prevention rates use 48 as the denominator. False alert and false block rates use 32.

## Limitations

The inputs are manually assigned and equally weighted. This deterministic model does not execute Ethereum transactions, replay the original attack, or benchmark commercial products. The results describe coverage under the specified assumptions, not measured production effectiveness.
