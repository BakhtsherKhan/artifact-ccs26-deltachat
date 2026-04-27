# Sanitized Attack Summary

This document summarizes the controlled attack experiment used in the paper. It intentionally does not include exploit-ready Frida scripts or operational message-forging code.

## Goal

The experiment evaluates whether an honest Delta Chat receiver can accept attacker-selected plaintext as an apparently authentic message when one sender-side device is fully compromised.

## Experimental Setting

The experiment was conducted in a closed laboratory environment using accounts and devices controlled by the authors. No third-party users, public traffic, or non-consensual data were involved.

The setup consisted of:

- one compromised sender-side Android device;
- one honest receiver device;
- controlled Delta Chat accounts;
- controlled network and runtime instrumentation environment.

## High-Level Method

The compromised sender device was instrumented at runtime to observe the boundary between:

1. the plaintext shown or intended at the sender interface; and
2. the plaintext passed into the cryptographic send path.

The experiment confirmed that attacker-selected plaintext could be introduced before cryptographic protection while the receiver still accepted the resulting message as a valid encrypted message from the sender identity.

## Evidence Collected

The study collected sanitized evidence including:

- sender-side intended plaintext;
- plaintext passed into the cryptographic send path;
- receiver-side displayed plaintext;
- redacted runtime logs;
- screenshots used only after removing sensitive identifiers.

## Safety and Redaction

The artifact does not include:

- exploit-ready Frida scripts;
- raw runtime hooks;
- operational message-forging code;
- account identifiers;
- device identifiers;
- authentication material;
- private message contents;
- unsanitized logs.

These materials are withheld to reduce misuse risk and protect privacy.

## Relation to Formal Models

The practical experiment motivates the formal origin-authenticity property checked in the Tamarin models. The vulnerable models demonstrate counterexample traces where receive acceptance is not uniquely justified by a corresponding honest send event. The fixed model strengthens authenticated device/channel binding to eliminate those traces under the modeled assumptions.