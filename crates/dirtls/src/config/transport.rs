use crate::{
    http_target::HttpTargetConfig,
    splice::{CHROME, EchLimit, EchOverflow},
    vision::{Seed, VISION_FLOW},
};
use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Deserializer, de::DeserializeOwned, de::Error};
use serde_json::Value;

/// The `transport` of VLESS. `R` is for REALITY, and `L` has the types that every protocol can use.
pub(crate) enum Transport<R, L> {
    Reality(Box<R>),
    Link(L),
}

impl<R, L: Default> Default for Transport<R, L> {
    fn default() -> Self {
        Self::Link(L::default())
    }
}

impl<'de, R, L> Deserialize<'de> for Transport<R, L>
where
    R: DeserializeOwned + Default,
    L: DeserializeOwned,
{
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
        #[serde(bound = "R: DeserializeOwned + Default")]
        enum Reality<R> {
            Reality {
                #[serde(default)]
                config: Box<R>,
            },
        }

        let value = Value::deserialize(deserializer)?;
        if value.get("type").and_then(Value::as_str) != Some("reality") {
            let link = serde_json::from_value(value).map_err(D::Error::custom)?;
            return Ok(Self::Link(link));
        }
        let Reality::Reality { config } =
            serde_json::from_value(value).map_err(D::Error::custom)?;
        Ok(Self::Reality(config))
    }
}

/// `transport.config.ext` of REALITY: what other implementations do not have.
#[derive(Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub(crate) struct RealityExt {
    #[serde(default)]
    pub(super) dirtls: Dirtls,
    pub(super) vision_seed: Option<Seed>,
    /// Only for a server, instead of `target`: who answers the clients that are not ours.
    /// Every protocol may use it, so [`Self::is_empty`] leaves it out.
    pub(super) http_target: Option<HttpTargetConfig>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub(super) struct Dirtls {
    pub(super) enable: bool,
    /// Both sides need the same secret. It may stay here while DirTLS is off.
    pub(super) secret: Option<String>,
    /// The largest ECH payload that a spliced ClientHello may have.
    pub(super) max_ech: Option<usize>,
    pub(super) ech_overflow: Option<EchOverflow>,
}

impl RealityExt {
    pub(super) fn is_empty(&self) -> bool {
        let Dirtls {
            enable,
            secret,
            max_ech,
            ech_overflow,
        } = &self.dirtls;
        !enable
            && secret.is_none()
            && max_ech.is_none()
            && ech_overflow.is_none()
            && self.vision_seed.is_none()
    }

    /// What a client does with large ECH payloads. `None` if nothing is set.
    pub(super) fn ech_limit(&self) -> Result<Option<EchLimit>> {
        let (max, overflow) = (self.dirtls.max_ech, self.dirtls.ech_overflow);
        ensure!(
            max.is_none_or(|max| (CHROME[0]..=16000).contains(&max)),
            "dirtls max-ech must be between 144 and 16000"
        );
        let default = EchLimit::default();
        Ok((max.is_some() || overflow.is_some()).then(|| EchLimit {
            max: max.unwrap_or(default.max),
            overflow: overflow.unwrap_or(default.overflow),
        }))
    }

    /// The secret if DirTLS is on.
    pub(super) fn dirtls_secret(&mut self) -> Result<Option<String>> {
        let secret = self.dirtls.secret.take();
        ensure!(
            !self.dirtls.enable || secret.is_some(),
            "transport.config.ext.dirtls needs a secret"
        );
        Ok(secret.filter(|_| self.dirtls.enable))
    }
}

/// Whether `flow` turns on Vision. Without it, nothing leaves REALITY unencrypted.
pub(super) fn vision(flow: Option<&str>) -> Result<bool> {
    match flow {
        None | Some("") => Ok(false),
        Some(VISION_FLOW) => Ok(true),
        Some(_) => bail!("invalid VLESS flow"),
    }
}

/// Refuses the options of REALITY that only VLESS can use.
pub(crate) fn reality_only(flow: Option<&str>, ext: &RealityExt) -> Result<()> {
    ensure!(
        !vision(flow)? && ext.is_empty(),
        "transport.config.flow and ext are only for VLESS"
    );
    Ok(())
}
