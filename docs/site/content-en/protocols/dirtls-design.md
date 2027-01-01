---
title: How DirTLS Was Designed
sidebar_position: 1.6
section: wrapper
description: Why DirTLS exists, how it saves a round trip, and how it hides the real target in ECH.
---

# How DirTLS Was Designed

These are the author's design notes: why DirTLS exists, and the choices behind its disguise. For settings and formats, see [REALITY / Vision / DirTLS](/docs/protocols/dirtls/).

## The starting point: TLS in TLS

When you visit an HTTPS website through a TLS-based proxy, the outer TLS connection comes first, and a second TLS handshake runs inside it. A handshake is a series of short packets, so a regular pattern of short TLS records appears right after the outer connection is set up. Ordinary HTTPS requests rarely look like this, because the server usually returns a few large records at once. This is the trace of TLS in TLS.

AnyTLS and the Vision flow of REALITY both solve this with padding: they make the short records longer, so that they look like normal HTTPS. But padding causes a new problem. Every connection starts with these large packets, while the small requests that the imitated website should have are rare.

I ran a simple experiment. I mixed 3 AnyTLS flows into 20 normal HTTPS flows, did the same with 3 REALITY + Vision flows, and let Gemini Hydrogen look at the captures. It found all of the proxy flows.

Only finer control of the traffic can weaken such traces. AnyTLS is strong at this, while REALITY is rather fixed. I still chose REALITY, since it seems to be maintained more actively and Vision can forward the inner data directly. So I added adjustable padding to Vision, [`vision-seed`](/docs/config/inbounds/vless/#transport-config-ext-vision-seed). With sensible settings, the results got better.

## The real motive: latency

What really made me want DirTLS was latency.

REALITY has to finish the outer TLS handshake before it can carry any inner data. Each new website costs one more round trip between the client and the proxy server. Could the application's `ClientHello` leave earlier? That question led to DirTLS.

## The idea: swap the ClientHello

Four letters stand for the parties:

| Letter | Meaning |
| --- | --- |
| A | The application on your device |
| C | The proxy client |
| P | The proxy server |
| S | The website you visit |

1. A sends a `ClientHello` for S, and C intercepts it.
2. C replaces the domain with the cover name, puts the real target, encrypted, into the ECH data, and sends the result to P.
3. P decrypts the target, restores A's original `ClientHello`, and sends it to S.
4. From then on, P only forwards the data, and A and S complete the TLS handshake directly.

A firewall sees a visit to the cover website on P, while the data that follows is the same as in a direct visit to S. There is only one layer of TLS, so there is no TLS in TLS and nothing to pad. The outer handshake is gone as well, which saves a round trip.

## Why only TLS 1.3

TLS 1.2 sends the server's certificate in plain text, so forwarding it directly would reveal S. TLS 1.3 encrypts the certificate and does not have this problem.

If the target uses TLS 1.2, DirTLS [upgrades the same connection](/docs/protocols/dirtls/#three-handshake-paths) to REALITY + Vision. It does not reconnect, which saves the round trips of a new connection.

TLS 1.3 makes up more than 90% of TLS traffic (see [Cloudflare Radar](https://radar.cloudflare.com/adoption-and-usage), which counts QUIC separately), and TLS 1.2 is being phased out. Direct support for TLS 1.3 alone therefore covers most traffic.

## Making ECH look like GREASE

ECH is a TLS extension that encrypts the domain in the `ClientHello`. To keep it from being blocked for being rare, its designers added GREASE: a client may send random data in place of ECH even to websites that do not support it. Chrome and other major browsers do this by default, so normal traffic contains plenty of requests with ECH. DirTLS disguises its hidden data as GREASE.

That leaves the size. In some implementations, the size of ECH depends on the inner `ClientHello`. What DirTLS hides hardly varies in length, so this approach would produce only a few sizes and become a trace itself. BoringSSL, which Chrome uses, picks `144`, `176`, `208` or `240` bytes at random, in steps of `32` bytes. So I chose to imitate it:

- **A sent no ECH**: pick one of the four sizes at random.
- **A sent ECH**: add `32` bytes of hidden data, which gives exactly the next size.
- **A's ECH already has the maximum of `240` bytes**: more would exceed Chrome's range, so use REALITY instead, with `144` bytes of ECH.

Together, the last two rules move each of the four sizes on by one place. Each had a quarter of the connections before, and each still has a quarter afterwards:

![How the size of the ECH payload changes](/diagrams/en/dirtls-grease.svg)

The price is that about a quarter of the connections from Chrome use REALITY and take one more round trip. [`ech-overflow: side-channel`](/docs/protocols/dirtls/#side-channel) avoids it by sending what does not fit over another connection. For all rules, see [Padding](/docs/protocols/dirtls/#padding-looking-like-chrome-s-grease).

## Other protection

DirTLS is also designed against man-in-the-middle attacks, active probing and replays. The hidden data is bound to the whole `ClientHello`, so a change of any bit fails the check. Used data is not accepted again. Connections that fail the check go to the real cover website. For details, see [REALITY / Vision / DirTLS](/docs/protocols/dirtls/#dirtls).
