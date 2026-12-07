"""Reliability checks for the hybrid seal and the textbook RSA helpers.

A passing run shows that round-trips, fresh ciphertexts, tamper rejection, and
the statistical checks below behave as this code is written. It does not prove
a custom design is safe for real or sensitive data. The hybrid seal keeps
message secrecy and integrity in AES-256-GCM, with ML-KEM-768, X25519, and
HKDF-SHA256. The textbook RSA helpers are the teaching cipher from docs/example.md.
"""
