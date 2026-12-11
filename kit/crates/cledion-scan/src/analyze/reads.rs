//! What the analyzer reads beyond a call's own arguments and its client's: a timeout set where an
//! SDK lets it be set otherwise (an HTTP client, HTTP options, a botocore `Config`, a module
//! setting, an AWS request handler), and a key handed to a client's constructor.

use tree_sitter::Node;

use super::{Analyzer, Args};
use crate::catalog::{self, Family, Hit};
use crate::syntax::{field, kids};

/// Where a call's timeout is set, beyond the `timeout` names on the call and its client.
pub(super) enum Elsewhere<'t> {
    /// Set: the value that sets it.
    Set(Node<'t>),
    /// Set, if anywhere, on a client the scan cannot follow.
    Unknown,
    /// Not set anywhere the scan reads.
    NotSet,
}

impl<'t> Analyzer<'t> {
    /// The timeout a call has beyond its own arguments' and its client's `timeout`: an HTTP
    /// client holding one (`OpenAI(http_client=httpx.Client(timeout=20))`), LangChain's
    /// `default_request_timeout`, a botocore `Config` with a read or connect timeout,
    /// google-genai's `http_options` (on the client, or in the call's config),
    /// `litellm.request_timeout` set in the module, and for a Bedrock command the request handler
    /// of the client that sends it.
    pub(super) fn timeout_elsewhere(
        &self,
        hit: &Hit,
        call: Node<'t>,
        args: &Args<'t>,
        ctor: &Args<'t>,
    ) -> Elsewhere<'t> {
        let in_call_config = args
            .get("config")
            .and_then(|c| self.deep(c, &["http_options", "httpOptions"]))
            .and_then(|o| self.deep(o, &["timeout"]));
        let found = self
            .client_timeout(ctor)
            .or(in_call_config)
            .or_else(|| match hit.family {
                Family::LiteLlm => self.module_setting("litellm.request_timeout"),
                _ => None,
            });
        match found {
            Some(v) => Elsewhere::Set(v),
            None if hit.family == Family::BedrockCommand => self.sender_timeout(call),
            None if self.config_unread(ctor) => Elsewhere::Unknown,
            None => Elsewhere::NotSet,
        }
    }

    /// A `config` given to a client's constructor that the scan cannot read: a name imported
    /// from another module, one a function returns, or a `Config(...)` given a splat. It may set
    /// a timeout. A `Config(...)` or a dict the scan reads is no such one: holding no timeout, it
    /// sets none.
    pub(super) fn config_unread(&self, ctor: &Args<'t>) -> bool {
        let Some(c) = ctor.get("config") else {
            return false;
        };
        let v = self.through_name(c);
        match v.kind() {
            "dictionary" | "object" => false,
            "call" | "call_expression" | "new_expression" => {
                let config = self
                    .callee_path(v)
                    .is_some_and(|p| p == "Config" || p.ends_with(".Config"));
                !config || self.args(v).spread
            }
            _ => true,
        }
    }

    /// A timeout a client's constructor sets other than by `timeout`: an HTTP client holding
    /// one, LangChain's `default_request_timeout`, a botocore `Config` with a read or connect
    /// timeout (one of retries only sets none), google-genai's `http_options`.
    pub(super) fn client_timeout(&self, ctor: &Args<'t>) -> Option<Node<'t>> {
        ctor.any(&["http_client", "httpClient"])
            .and_then(|c| self.deep(c, &["timeout"]))
            .or_else(|| ctor.get("default_request_timeout"))
            .or_else(|| {
                ctor.get("config")
                    .and_then(|c| self.deep(c, &["read_timeout", "connect_timeout"]))
            })
            .or_else(|| {
                ctor.any(&["http_options", "httpOptions"])
                    .and_then(|o| self.deep(o, &["timeout"]))
            })
    }

    /// The value of one of `keys` in a dict, an object, a call's or a `new` expression's
    /// arguments (`httpx.Client(timeout=...)`, `{ timeout }`, `new NodeHttpHandler({ ... })`).
    fn deep(&self, n: Node<'t>, keys: &[&str]) -> Option<Node<'t>> {
        let v = self.through_name(n);
        if v.kind() == "new_expression" {
            let a = self.args(v);
            return keys.iter().find_map(|k| a.get(k));
        }
        self.member_any(v, keys)
    }

    /// The value a module-level statement gives `name` (`litellm.request_timeout = 45`).
    fn module_setting(&self, name: &str) -> Option<Node<'t>> {
        kids(self.tree.root_node())
            .into_iter()
            .filter(|s| s.kind() == "expression_statement")
            .filter_map(|s| kids(s).into_iter().find(|a| a.kind() == "assignment"))
            .find(|a| field(*a, "left").is_some_and(|l| self.t(l) == name))
            .and_then(|a| field(a, "right"))
    }

    /// A Bedrock command's timeout: the request handler's of the client that sends it
    /// (`new BedrockRuntimeClient({ requestHandler: { requestTimeout } })`). Unknown when the
    /// client is not one the scan sees made, or the command is not seen sent.
    fn sender_timeout(&self, command: Node<'t>) -> Elsewhere<'t> {
        let Some(send) = self.send_of(command) else {
            return Elsewhere::Unknown;
        };
        let Some(client) = field(send, "function").and_then(|f| field(f, "object")) else {
            return Elsewhere::Unknown;
        };
        let Some(made) = self.resolve(client).and_then(|r| r.ctor) else {
            return Elsewhere::Unknown;
        };
        let made = self.args(made);
        let handler = made
            .get("requestHandler")
            .and_then(|h| self.deep(h, &["requestTimeout", "connectionTimeout"]));
        match handler {
            Some(v) => Elsewhere::Set(v),
            None if made.spread => Elsewhere::Unknown,
            None => Elsewhere::NotSet,
        }
    }

    /// The `client.send(...)` call that sends `command`: the call it is the first argument of,
    /// or, for a command given to a name, a call in the file that sends that name.
    fn send_of(&self, command: Node<'t>) -> Option<Node<'t>> {
        let sends = |c: Node<'t>| {
            c.kind() == "call_expression"
                && field(c, "function").is_some_and(|f| {
                    f.kind() == "member_expression"
                        && field(f, "property").is_some_and(|p| self.t(p) == "send")
                })
        };
        let first_argument =
            |c: Node<'t>| field(c, "arguments").and_then(|a| kids(a).first().copied());
        let mut up = command.parent();
        while let Some(p) = up.filter(|p| {
            matches!(
                p.kind(),
                "parenthesized_expression" | "await_expression" | "as_expression"
            )
        }) {
            up = p.parent();
        }
        let p = up?;
        if p.kind() == "arguments" {
            let c = p.parent()?;
            return (sends(c) && first_argument(c).is_some()).then_some(c);
        }
        if p.kind() != "variable_declarator" {
            return None;
        }
        let name = self.t(field(p, "name")?);
        let mut stack = vec![self.tree.root_node()];
        while let Some(n) = stack.pop() {
            if sends(n) && first_argument(n).is_some_and(|a| self.t(a) == name) {
                return Some(n);
            }
            stack.extend(kids(n));
        }
        None
    }

    /// A LangChain model object an agent is given (`create_react_agent(llm, tools)`, `{ llm }`):
    /// the model its constructor names, and its class's provider.
    pub(super) fn lc_model_object(&self, n: Node<'t>) -> Option<(Option<Node<'t>>, &'static str)> {
        let v = if n.kind() == "shorthand_property_identifier" {
            crate::syntax::unwrap(self.single_value(self.t(n))?)
        } else {
            self.through_name(n)
        };
        if !matches!(v.kind(), "call" | "call_expression" | "new_expression") {
            return None;
        }
        let path = self.callee_path(v)?;
        let provider = catalog::langchain_provider(catalog::class_of(&path))?;
        let made = self.args(v);
        Some((
            made.any(&["model", "model_name", "model_id", "modelName", "modelId"]),
            provider,
        ))
    }

    /// A string handed first to the constructor of a client that takes its key there
    /// (`cohere.ClientV2("...")`): the name it stands for, `api_key`, so that it is read as a
    /// value given to that name.
    pub(super) fn client_key_argument(&self, s: Node<'t>) -> Option<String> {
        let list = s
            .parent()
            .filter(|p| matches!(p.kind(), "argument_list" | "arguments"))?;
        if kids(list).first() != Some(&s) {
            return None;
        }
        let path = self.callee_path(list.parent()?)?;
        catalog::key_constructor(&path).then(|| "api_key".to_string())
    }
}
