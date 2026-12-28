use std::str::FromStr;

use anyhow::{Context, Result, bail};
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use serde_json::{Map, Value, json};

use super::Resolver;

pub(crate) use crate::cache::{
    AnswerCache, DEFAULT_CACHE_CAPACITY, DEFAULT_CACHE_TTL, DEFAULT_MAX_CONCURRENT,
    DEFAULT_MSG_CACHE_CAPACITY, MessageCache,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsPerf {
    pub answer_cache_min: usize,
    pub answer_cache_max: usize,
    pub message_cache_min: usize,
    pub message_cache_max: usize,
    pub max_concurrent: usize,
    pub dynamic_scaling: bool,
}

impl Default for DnsPerf {
    fn default() -> Self {
        Self {
            answer_cache_min: DEFAULT_CACHE_CAPACITY,
            answer_cache_max: DEFAULT_CACHE_CAPACITY,
            message_cache_min: DEFAULT_MSG_CACHE_CAPACITY,
            message_cache_max: DEFAULT_MSG_CACHE_CAPACITY,
            max_concurrent: DEFAULT_MAX_CONCURRENT,
            dynamic_scaling: false,
        }
    }
}

impl Resolver {
    pub async fn query(&self, name: &str, kind: &str) -> Result<Value> {
        let request = build_query_packet(name, kind)?;
        let response = self.exchange(request).await?;
        parse_response_json(&response)
    }
}

fn parse_query_name(raw: &str) -> Result<Name> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("dns query name must not be empty");
    }
    if trimmed
        .chars()
        .any(|c| c.is_whitespace() || c.is_ascii_control())
    {
        bail!("invalid dns query name: {raw:?}");
    }
    if trimmed != "." && (trimmed.starts_with('.') || trimmed.contains("..")) {
        bail!("invalid dns query name: {raw:?}");
    }

    let mut name =
        Name::from_utf8(trimmed).with_context(|| format!("invalid dns query name: {raw:?}"))?;
    name.set_fqdn(true);
    Ok(name)
}

fn parse_record_type(raw: &str) -> Result<RecordType> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(RecordType::A);
    }

    let upper = trimmed.to_ascii_uppercase();
    let record_type = if upper.chars().all(|c| c.is_ascii_digit()) {
        let code: u16 = upper
            .parse()
            .with_context(|| format!("invalid dns query type: {raw:?}"))?;
        RecordType::from(code)
    } else {
        RecordType::from_str(&upper)
            .with_context(|| format!("unsupported dns query type: {raw:?}"))?
    };

    if matches!(
        record_type,
        RecordType::ZERO
            | RecordType::OPT
            | RecordType::AXFR
            | RecordType::IXFR
            | RecordType::Unknown(_)
    ) {
        bail!("unsupported dns query type: {raw:?}");
    }

    Ok(record_type)
}

fn build_query_packet(name: &str, kind: &str) -> Result<Vec<u8>> {
    let fqdn = parse_query_name(name)?;
    let record_type = parse_record_type(kind)?;

    let mut message = Message::new();
    message
        .set_id(0)
        .set_message_type(MessageType::Query)
        .set_op_code(OpCode::Query)
        .set_recursion_desired(true)
        .add_query(Query::query(fqdn, record_type));

    message
        .to_bytes()
        .context("failed to encode dns query packet")
}

fn parse_response_json(raw: &[u8]) -> Result<Value> {
    crate::validate_dns_wire_counts(raw)?;
    let message = Message::from_bytes(raw).context("failed to decode dns response packet")?;
    Ok(message_to_json(&message))
}

fn message_to_json(message: &Message) -> Value {
    let mut obj = Map::new();
    obj.insert("Status".into(), json!(u16::from(message.response_code())));
    obj.insert("TC".into(), json!(message.truncated()));
    obj.insert("RD".into(), json!(message.recursion_desired()));
    obj.insert("RA".into(), json!(message.recursion_available()));
    obj.insert("AD".into(), json!(message.authentic_data()));
    obj.insert("CD".into(), json!(message.checking_disabled()));

    let questions: Vec<Value> = message
        .queries()
        .iter()
        .map(|q| {
            json!({
                "name": fqdn_string(q.name()),
                "type": u16::from(q.query_type()),
            })
        })
        .collect();
    if !questions.is_empty() {
        obj.insert("Question".into(), Value::Array(questions));
    }

    let answers = records_to_json(message.answers());
    if !answers.is_empty() {
        obj.insert("Answer".into(), Value::Array(answers));
    }

    let authority = records_to_json(message.name_servers());
    if !authority.is_empty() {
        obj.insert("Authority".into(), Value::Array(authority));
    }

    let additional = records_to_json(message.additionals());
    if !additional.is_empty() {
        obj.insert("Additional".into(), Value::Array(additional));
    }

    Value::Object(obj)
}

fn records_to_json(records: &[Record]) -> Vec<Value> {
    records
        .iter()
        .filter(|r| r.record_type() != RecordType::OPT)
        .map(|r| {
            json!({
                "name": fqdn_string(r.name()),
                "type": u16::from(r.record_type()),
                "TTL": r.ttl(),
                "data": r.data().map(format_rdata).unwrap_or_default(),
            })
        })
        .collect()
}

fn fqdn_string(name: &Name) -> String {
    let mut rendered = name.to_utf8();
    if !rendered.ends_with('.') {
        rendered.push('.');
    }
    rendered
}

fn format_rdata(rdata: &RData) -> String {
    match rdata {
        RData::A(a) => a.0.to_string(),
        RData::AAAA(aaaa) => aaaa.0.to_string(),
        RData::CNAME(cname) => fqdn_string(&cname.0),
        RData::NS(ns) => fqdn_string(&ns.0),
        RData::PTR(ptr) => fqdn_string(&ptr.0),
        RData::MX(mx) => format!("{} {}", mx.preference(), fqdn_string(mx.exchange())),
        RData::TXT(txt) => txt.to_string(),
        RData::SOA(soa) => format!(
            "{} {} {} {} {} {} {}",
            fqdn_string(soa.mname()),
            fqdn_string(soa.rname()),
            soa.serial(),
            soa.refresh(),
            soa.retry(),
            soa.expire(),
            soa.minimum(),
        ),
        RData::SRV(srv) => format!(
            "{} {} {} {}",
            srv.priority(),
            srv.weight(),
            srv.port(),
            fqdn_string(srv.target()),
        ),
        RData::CAA(caa) => caa.to_string(),
        RData::HTTPS(https) => https.to_string(),
        RData::SVCB(svcb) => svcb.to_string(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use hickory_proto::op::ResponseCode;
    use hickory_proto::rr::rdata::{A, AAAA, CAA, CNAME, MX, NS, PTR, SOA, SRV, TXT};

    use super::*;

    #[test]
    fn query_name_validation_and_trailing_dot() {
        assert_eq!(
            parse_query_name("example.com").unwrap().to_utf8(),
            "example.com."
        );
        assert_eq!(
            parse_query_name("  Example.COM.  ").unwrap().to_utf8(),
            "example.com."
        );
        assert_eq!(parse_query_name(".").unwrap().to_utf8(), ".");

        assert!(parse_query_name("").is_err());
        assert!(parse_query_name("   ").is_err());
        assert!(parse_query_name("a..b.com").is_err());
        assert!(parse_query_name(".example.com").is_err());
        assert!(parse_query_name("bad host.com").is_err());
    }

    #[test]
    fn record_type_parsing_and_validation() {
        assert_eq!(parse_record_type("").unwrap(), RecordType::A);
        assert_eq!(parse_record_type("  ").unwrap(), RecordType::A);
        assert_eq!(parse_record_type("a").unwrap(), RecordType::A);
        assert_eq!(parse_record_type("AAAA").unwrap(), RecordType::AAAA);
        assert_eq!(parse_record_type("cname").unwrap(), RecordType::CNAME);
        assert_eq!(parse_record_type("txt").unwrap(), RecordType::TXT);
        assert_eq!(parse_record_type("https").unwrap(), RecordType::HTTPS);
        assert_eq!(parse_record_type("1").unwrap(), RecordType::A);
        assert_eq!(parse_record_type("28").unwrap(), RecordType::AAAA);

        assert!(parse_record_type("0").is_err());
        assert!(parse_record_type("OPT").is_err());
        assert!(parse_record_type("41").is_err());
        assert!(parse_record_type("AXFR").is_err());
        assert!(parse_record_type("NOT_A_TYPE").is_err());
        assert!(parse_record_type("65000").is_err());
    }

    #[test]
    fn build_query_packet_roundtrip() {
        let packet = build_query_packet("example.com", "aaaa").unwrap();
        let message = Message::from_bytes(&packet).unwrap();
        assert_eq!(message.message_type(), MessageType::Query);
        assert_eq!(message.op_code(), OpCode::Query);
        assert!(message.recursion_desired());
        assert_eq!(message.queries().len(), 1);
        assert_eq!(message.queries()[0].name().to_utf8(), "example.com.");
        assert_eq!(message.queries()[0].query_type(), RecordType::AAAA);
    }

    #[test]
    fn response_json_matches_clash_google_format_and_rdata_types() {
        let mut response = Message::new();
        response
            .set_id(42)
            .set_message_type(MessageType::Response)
            .set_op_code(OpCode::Query)
            .set_recursion_desired(true)
            .set_recursion_available(true)
            .set_response_code(ResponseCode::NoError)
            .add_query(Query::query(
                Name::from_ascii("example.com.").unwrap(),
                RecordType::A,
            ));

        let owner = Name::from_ascii("example.com.").unwrap();
        response.add_answer(Record::from_rdata(
            owner.clone(),
            60,
            RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
        ));
        response.add_answer(Record::from_rdata(
            owner.clone(),
            120,
            RData::AAAA(AAAA("2606:2800:220:1:248:1893:25c8:1946".parse().unwrap())),
        ));
        response.add_answer(Record::from_rdata(
            owner.clone(),
            300,
            RData::CNAME(CNAME(Name::from_ascii("alias.example.com.").unwrap())),
        ));
        response.add_answer(Record::from_rdata(
            owner.clone(),
            300,
            RData::MX(MX::new(10, Name::from_ascii("mail.example.com.").unwrap())),
        ));
        response.add_answer(Record::from_rdata(
            owner.clone(),
            300,
            RData::TXT(TXT::new(vec!["v=spf1 ~all".into()])),
        ));
        response.add_answer(Record::from_rdata(
            owner.clone(),
            300,
            RData::NS(NS(Name::from_ascii("ns1.example.com.").unwrap())),
        ));
        response.add_answer(Record::from_rdata(
            owner.clone(),
            300,
            RData::PTR(PTR(Name::from_ascii("ptr.example.com.").unwrap())),
        ));
        response.add_answer(Record::from_rdata(
            owner.clone(),
            300,
            RData::SRV(SRV::new(
                10,
                20,
                443,
                Name::from_ascii("svc.example.com.").unwrap(),
            )),
        ));
        response.add_answer(Record::from_rdata(
            owner.clone(),
            300,
            RData::CAA(CAA::new_issue(
                false,
                Some(Name::from_ascii("letsencrypt.org").unwrap()),
                Vec::new(),
            )),
        ));
        response.add_name_server(Record::from_rdata(
            owner,
            600,
            RData::SOA(SOA::new(
                Name::from_ascii("ns1.example.com.").unwrap(),
                Name::from_ascii("admin.example.com.").unwrap(),
                2026121601,
                3600,
                900,
                1209600,
                300,
            )),
        ));
        response.add_additional(Record::from_rdata(
            Name::from_ascii("ns1.example.com.").unwrap(),
            600,
            RData::A(A(Ipv4Addr::new(198, 51, 100, 1))),
        ));

        let wire = response.to_bytes().unwrap();
        let json = parse_response_json(&wire).unwrap();

        assert_eq!(json["Status"], 0);
        assert_eq!(json["TC"], false);
        assert_eq!(json["RD"], true);
        assert_eq!(json["RA"], true);
        assert_eq!(json["AD"], false);
        assert_eq!(json["CD"], false);

        assert_eq!(json["Question"][0]["name"], "example.com.");
        assert_eq!(json["Question"][0]["type"], 1);

        let answers = json["Answer"].as_array().unwrap();
        assert_eq!(answers.len(), 9);
        assert_eq!(answers[0]["data"], "93.184.216.34");
        assert_eq!(answers[0]["TTL"], 60);
        assert_eq!(answers[1]["data"], "2606:2800:220:1:248:1893:25c8:1946");
        assert_eq!(answers[2]["data"], "alias.example.com.");
        assert_eq!(answers[3]["data"], "10 mail.example.com.");
        assert_eq!(answers[4]["data"], "v=spf1 ~all");
        assert_eq!(answers[5]["data"], "ns1.example.com.");
        assert_eq!(answers[6]["data"], "ptr.example.com.");
        assert_eq!(answers[7]["data"], "10 20 443 svc.example.com.");
        assert_eq!(answers[8]["data"], "0 issue \"letsencrypt.org\"");

        let authority = json["Authority"].as_array().unwrap();
        assert_eq!(authority.len(), 1);
        assert_eq!(
            authority[0]["data"],
            "ns1.example.com. admin.example.com. 2026121601 3600 900 1209600 300"
        );

        let additional = json["Additional"].as_array().unwrap();
        assert_eq!(additional.len(), 1);
        assert_eq!(additional[0]["name"], "ns1.example.com.");
        assert_eq!(additional[0]["data"], "198.51.100.1");
    }

    #[test]
    fn nxdomain_omits_empty_answer_sections() {
        let mut response = Message::new();
        response
            .set_message_type(MessageType::Response)
            .set_response_code(ResponseCode::NXDomain)
            .set_recursion_desired(true)
            .add_query(Query::query(
                Name::from_ascii("missing.example.").unwrap(),
                RecordType::A,
            ));

        let json = parse_response_json(&response.to_bytes().unwrap()).unwrap();
        assert_eq!(json["Status"], 3);
        assert!(json.get("Answer").is_none());
        assert!(json.get("Authority").is_none());
        assert!(json.get("Additional").is_none());
    }
}
