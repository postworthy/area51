//! One fixed, public-document lookup for compatible local Director models.

use serde::Deserialize;
use serde_json::{Value, json};

use crate::Result;

const NAME: &str = "area51_help";
const MAX_OPERATOR_ARGUMENT_BYTES: usize = 32 * 1024;
pub(super) const MAX_LOOKUPS: usize = 5;
pub(super) const MAX_OPERATOR_LOOKUPS: usize = 24;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    action: Action,
    key: String,
    part: Option<usize>,
}

#[derive(Default)]
pub(super) struct Calls(Vec<Call>);

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Action {
    Search,
    Manual,
    Command,
    Skill,
}

pub(super) fn declaration() -> Value {
    json!([{"type":"function","function":{
        "name": NAME,
        "description":"Discover this build's public AREA51 capabilities. Search by keyword, read a manual section or skill by ID, or look up command syntax by prefix. Cannot inspect live state or run commands.",
        "parameters":{"type":"object","properties":{
            "action":{"type":"string","enum":["search","manual","command","skill"]},
            "key":{"type":"string","description":"Search keywords, exact manual or skill ID, or command prefix without the area51 executable name."},
            "part":{"type":"integer","description":"Manual part number when needed, starting at 1."}},
            "required":["action","key"],"additionalProperties":false}
    }}])
}

#[derive(Default)]
struct Call {
    id: String,
    name: String,
    arguments: String,
}

fn append(field: &mut String, fragment: &Value, limit: usize) -> Result<()> {
    if !fragment.is_null() {
        let fragment = fragment
            .as_str()
            .ok_or("Invalid public help tool fragment.")?;
        if field.len() + fragment.len() > limit {
            return Err("Public help tool call exceeded its bound.".into());
        }
        field.push_str(fragment);
    }
    Ok(())
}

impl Calls {
    pub(super) fn collect(&mut self, value: &Value) -> Result<()> {
        let calls = value.as_array().ok_or("Invalid public help tool calls.")?;
        for call in calls {
            let index = call["index"]
                .as_u64()
                .filter(|i| *i < MAX_OPERATOR_LOOKUPS as u64)
                .ok_or("Invalid public help tool call index.")? as usize;
            if index > self.0.len() || (!call["type"].is_null() && call["type"] != "function") {
                return Err("Invalid public help tool call type or index.".into());
            }
            if index == self.0.len() {
                self.0.push(Call::default());
            }
            let pending = &mut self.0[index];
            append(&mut pending.id, &call["id"], 128)?;
            append(&mut pending.name, &call["function"]["name"], 32)?;
            append(
                &mut pending.arguments,
                &call["function"]["arguments"],
                MAX_OPERATOR_ARGUMENT_BYTES,
            )?;
        }
        Ok(())
    }

    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(super) fn len(&self) -> usize {
        self.0.len()
    }

    pub(super) fn continuation(
        self,
        body: &mut Value,
        remaining: usize,
        preamble: &str,
        mut operator: Option<&mut super::operator::Operator>,
    ) -> Result<usize> {
        let count = self.0.len();
        if count > remaining {
            return Err("The public help lookup limit was reached.".into());
        }
        let mut calls = Vec::new();
        let mut results = Vec::new();
        for (i, call) in self.0.iter().enumerate() {
            call.validate_id()?;
            if self.0[..i].iter().any(|prior| prior.id == call.id) {
                return Err("Duplicate public help call ID. Nothing was run.".into());
            }
        }
        for call in self.0 {
            let content =
                match call.name.as_str() {
                    NAME => call.resolve()?,
                    "area51_operate" => match operator.as_deref_mut() {
                        Some(operator) => operator.invoke_model(&call.arguments).unwrap_or_else(
                            |error| {
                                json!({"status":"denied","effect":"none","error":error.to_string()})
                                    .to_string()
                            },
                        ),
                        None => return Err("Local operator actions were not authorized.".into()),
                    },
                    _ => return Err("The assistant requested an unsupported tool.".into()),
                };
            calls.push(json!({"type":"function","id":call.id,
                "function":{"name":call.name,"arguments":call.arguments}}));
            results.push(json!({"role":"tool","tool_call_id":call.id,"content":content}));
        }
        let messages = body["messages"]
            .as_array_mut()
            .ok_or("No chat messages for the help result.")?;
        let content = (!preamble.is_empty()).then_some(preamble);
        messages.push(json!({"role":"assistant","content":content,"tool_calls":calls}));
        messages.extend(results);
        Ok(count)
    }
}

impl Call {
    fn validate_id(&self) -> Result<()> {
        if self.id.is_empty()
            || !self
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        {
            return Err(
                "The local assistant requested an unsupported tool. Nothing was run.".into(),
            );
        }
        Ok(())
    }

    fn resolve(&self) -> Result<String> {
        if self.arguments.len() > 256 {
            return Err("Public help arguments exceed their bound.".into());
        }
        let args: Arguments = serde_json::from_str(&self.arguments)
            .map_err(|_| "Invalid public help request. Nothing was run.")?;
        let key = args.key.trim();
        if key.is_empty()
            || key.len() > 120
            || key.chars().any(char::is_control)
            || (args.part.is_some() && !matches!(args.action, Action::Manual))
        {
            return Err("Invalid public help request. Nothing was run.".into());
        }
        Ok(match args.action {
            Action::Search => crate::public_docs::search(key),
            Action::Manual => crate::public_docs::manual(key, args.part.unwrap_or(1)),
            Action::Command => crate::public_docs::command(key),
            Action::Skill => crate::public_docs::skill(key).to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_lookup_batches_are_revision_local_and_spend_one_unit_per_call() {
        fn batch(second_id: &str) -> Calls {
            let mut calls = Calls::default();
            calls
                .collect(&json!([
                    {"index":0,"id":"first","function":{"name":NAME,
                      "arguments":"{\"action\":\"search\",\"key\":\"contractors\"}"}},
                    {"index":1,"id":second_id,"function":{"name":NAME,
                      "arguments":"{\"action\":\"command\",\"key\":"}}
                ]))
                .unwrap();
            calls
                .collect(&json!([
                    {"index":1,"function":{"arguments":"\"contractor import codex\"}"}}
                ]))
                .unwrap();
            calls
        }
        let mut body = json!({"messages":[]});
        assert!(
            batch("second")
                .continuation(&mut body, 1, "", None)
                .is_err()
        );
        assert!(batch("first").continuation(&mut body, 2, "", None).is_err());
        assert_eq!(body, json!({"messages":[]}));
        assert_eq!(
            batch("second")
                .continuation(&mut body, 2, "Checking.", None)
                .unwrap(),
            2
        );
        let messages = body["messages"].as_array().unwrap();
        assert_eq!(messages.len(), 3);
        assert_eq!(messages[0]["tool_calls"].as_array().unwrap().len(), 2);
        assert_eq!(messages[0]["content"], "Checking.");
        assert_eq!(messages[1]["tool_call_id"], "first");
        assert_eq!(messages[2]["tool_call_id"], "second");
        assert_eq!(
            messages[2]["content"],
            "area51 contractor import codex LINUX_CODEX"
        );
    }

    #[test]
    fn streamed_batches_can_use_the_operator_ceiling_without_raising_public_help_authority() {
        let input = |count| {
            json!(
                (0..count)
                    .map(|i| json!({"index":i,"id":format!("call-{i}"),"function":{
                        "name":NAME,"arguments":r#"{"action":"search","key":"contractors"}"#
                    }}))
                    .collect::<Vec<_>>()
            )
        };
        let mut calls = Calls::default();
        calls.collect(&input(MAX_LOOKUPS + 1)).unwrap();
        assert_eq!(calls.len(), MAX_LOOKUPS + 1);
        let mut body = json!({"messages":[]});
        assert!(
            calls
                .continuation(&mut body, MAX_LOOKUPS, "", None)
                .is_err()
        );
        assert_eq!(body, json!({"messages":[]}));
        assert!(
            Calls::default()
                .collect(&input(MAX_OPERATOR_LOOKUPS + 1))
                .is_err()
        );
    }

    #[test]
    fn public_lookup_never_accepts_commands_or_private_arguments() {
        for (name, arguments) in [
            ("run_command", r#"{"action":"search","key":"contractors"}"#),
            (
                NAME,
                r#"{"action":"manual","key":"contractors","path":"/private/mission"}"#,
            ),
            (NAME, r#"{"action":"read_file","key":"/private/mission"}"#),
        ] {
            let mut call = Calls::default();
            call.collect(
                &json!([{"index":0,"id":"help1","function":{"name":name,"arguments":arguments}}]),
            )
            .unwrap();
            let mut body = json!({"messages":[]});
            assert!(call.continuation(&mut body, MAX_LOOKUPS, "", None).is_err());
            assert_eq!(body, json!({"messages":[]}));
        }
    }
}
