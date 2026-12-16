//! `$method=`，对应 Go `rulemodifiers/method.go`。

use zen_core::types::ReqInfo;

use crate::error::RuleError;

/// `$method=` 修饰符（请求方法白名单/黑名单，大小写不敏感地按大写比较）。
#[derive(Debug, Clone, Default)]
pub struct Method {
    methods: Vec<String>,
    inverted: bool,
}

impl Method {
    /// Go: `MethodModifier.Parse`（method.go:29）。
    pub fn parse(modifier: &str) -> Result<Self, RuleError> {
        let Some(eq_index) = modifier.find('=') else {
            return Err(RuleError::new(modifier, "invalid method modifier"));
        };
        let value = &modifier[eq_index + 1..];

        let inverted = value.starts_with('~');
        let mut methods: Vec<String> = Vec::new();

        for part in value.split('|') {
            let mut part = part;
            let part_inverted = part.starts_with('~');
            if part_inverted {
                part = &part[1..];
            }
            if part_inverted != inverted {
                return Err(RuleError::new(
                    modifier,
                    "cannot mix inverted and non-inverted methods",
                ));
            }
            if part.is_empty() {
                return Err(RuleError::new(modifier, "empty method"));
            }
            methods.push(part.to_ascii_uppercase());
        }

        Ok(Self { methods, inverted })
    }

    pub fn methods(&self) -> &[String] {
        &self.methods
    }

    pub fn is_inverted(&self) -> bool {
        self.inverted
    }

    /// Go: `MethodModifier.ShouldMatchReq`（method.go:62）。
    pub fn matches_req(&self, req: &ReqInfo) -> bool {
        let request_method = req.method.as_str().to_ascii_uppercase();
        let matched = self.methods.iter().any(|m| m == &request_method);
        if self.inverted {
            !matched
        } else {
            matched
        }
    }

    /// Go: `MethodModifier.ShouldMatchRes`（上游 method.go:59-67）：委托请求侧判定。
    ///
    /// v3.3（条目 3）：旧实现恒 false，导致响应侧 `$method` 条件永远不命中；上游
    /// e9f2455 起响应侧复用请求侧逻辑（注释原话 "so response matching stays in sync"），
    /// 响应没有关联请求时才会 false。
    pub fn matches_res(&self, req: Option<&ReqInfo>) -> bool {
        match req {
            Some(req) => self.matches_req(req),
            None => false,
        }
    }

    /// Go: `MethodModifier.Cancels`（method.go:72）：多重集 + 取反一致。
    pub fn cancels(&self, other: &Method) -> bool {
        if self.methods.len() != other.methods.len() || self.inverted != other.inverted {
            return false;
        }
        let mut used = vec![false; other.methods.len()];
        for method in &self.methods {
            let mut found = false;
            for (i, candidate) in other.methods.iter().enumerate() {
                if used[i] {
                    continue;
                }
                if method == candidate {
                    used[i] = true;
                    found = true;
                    break;
                }
            }
            if !found {
                return false;
            }
        }
        true
    }
}
