# rust-qolsys

Qolsys IQ alarm panels over their local TLS control interface (pinned certificate).

A [HomeControl](https://github.com/alexraddas) device driver in Rust, published so it can be reused as a starting point in other projects. It implements the `Driver` trait from [rust-driver-sdk](https://github.com/alexraddas/rust-driver-sdk) and has no dependency on the rest of HomeControl.

## What it does

Qolsys IQ Panel (2 / 2+ / 4) over its local "Control4" interface: JSON
over TLS on port 12345 (src/drivers/qolsys.ts, qolsys/client.ts and
qolsys/protocol.ts). A gateway driver. Same behaviour, same messages,
the same request bytes.

The panel's certificate is self-signed: with a pinned fingerprint
anything else is refused before the token is sent. Alarm codes arrive as
a command's CODE parameter, go to the panel, and are never stored or logged.

## Notes

TLS with a pinned certificate; requests byte for byte as before

## Interface

- Driver id: `qolsys` (gateway: one instance serves several devices, commands are addressed by proxy id)
- Settings read (`ctx.prop`): `Certificate Fingerprint`, `Host`, `Port`, `Token`
- Commands handled: `ARM_AWAY`, `ARM_STAY`, `DISARM`, `TRIGGER_ALARM`, `ZONE_ACTIVE`, `ZONE_UPDATE`

## Using it in your own program

```toml
[dependencies]
rust-qolsys = { git = "https://github.com/alexraddas/rust-qolsys" }
hc-driver-sdk = { git = "https://github.com/alexraddas/rust-driver-sdk", tag = "v0.1.0" }
tokio = { version = "1", features = ["full"] }
```

```rust
use hc_driver_sdk::{Driver, ctx::Ctx};
use hc_driver_sdk::protocol::{DeviceConfig, GatewayConfig, ProxyBinding};
use std::{collections::HashMap, sync::Arc};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Everything the driver reports arrives here as one JSON line each:
    // {"id":1,"m":{"t":"state","proxyId":..,"patch":{..}}}, events, status, logs.
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let settings: HashMap<String, String> = HashMap::from([("Certificate Fingerprint".into(), "...".into())]);
    // A gateway serves several devices: its own settings, plus each device it
    // looks after with the proxies (controls) it reports on. The proxy types
    // it expects are in the driver's source.
    let devices = vec![DeviceConfig { device_id: 2, name: "My qolsys".into(), address: None, properties: HashMap::new(), proxies: vec![ProxyBinding { proxy_id: 10, kind: "proxy_type".into(), binding_id: 1, name: "Main".into() }] }];
    let gateway = GatewayConfig { name: "qolsys".into(), properties: settings };
    let ctx = Ctx::gateway(1, tx, gateway, devices, HashMap::new());
    let driver: Arc<dyn Driver> = Arc::new(qolsys::Qolsys::new(ctx.clone()));
    driver.clone().start().await?;
    tokio::spawn(async move { while let Some(line) = rx.recv().await { println!("{line}"); } });
    // driver.command(target, "SOME_COMMAND", &params).await?;
    tokio::signal::ctrl_c().await?;
    driver.stop().await;
    Ok(())
}
```

See the [rust-driver-sdk README](https://github.com/alexraddas/rust-driver-sdk#readme) for the message format and the `Ctx` API.

## Development

```sh
cargo test
cargo clippy --all-targets -- -D warnings
```

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
