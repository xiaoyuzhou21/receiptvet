//! Built-in deterministic tools for `run`. Every tool here is read-only
//! and deterministic, which is exactly the class that may be cached.
//! Write tools are never result-cached in this design; they belong in a
//! host that registers intent/outcome around them.

use crate::json::Value;
use crate::sha256::sha256_hex;
use std::collections::{BTreeMap, HashMap, HashSet};

pub struct ToolSpec {
    pub name: &'static str,
    pub version: &'static str,
    pub file_arg: bool,
    pub description_zh: &'static str,
    pub description_en: &'static str,
}

pub const TOOLS: &[ToolSpec] = &[
    ToolSpec {
        name: "echo",
        version: "1",
        file_arg: false,
        description_zh: "原样返回 text",
        description_en: "Return text unchanged",
    },
    ToolSpec {
        name: "upper",
        version: "1",
        file_arg: false,
        description_zh: "text 转大写",
        description_en: "Uppercase text",
    },
    ToolSpec {
        name: "hash_text",
        version: "1",
        file_arg: false,
        description_zh: "text 的 SHA-256",
        description_en: "SHA-256 of text",
    },
    ToolSpec {
        name: "sum",
        version: "1",
        file_arg: false,
        description_zh: "numbers 求和与计数",
        description_en: "Sum and count of numbers",
    },
    ToolSpec {
        name: "analyze_file",
        version: "1",
        file_arg: true,
        description_zh: "扫描文件：行/词/唯一词/二元组/字节熵/top 词（内容寻址）",
        description_en:
            "Scan a file: lines/words/unique/bigrams/entropy/top words (content-addressed)",
    },
    ToolSpec {
        name: "count_pattern",
        version: "1",
        file_arg: true,
        description_zh: "统计 pattern 在文件中的出现次数（内容寻址）",
        description_en: "Count pattern occurrences in a file (content-addressed)",
    },
    ToolSpec {
        name: "hash_file",
        version: "1",
        file_arg: true,
        description_zh: "文件内容的 SHA-256 与字节数（内容寻址）",
        description_en: "SHA-256 and byte count of file content (content-addressed)",
    },
];

pub fn spec(name: &str) -> Option<&'static ToolSpec> {
    TOOLS.iter().find(|t| t.name == name)
}

/// Args as they enter the cache key. For file tools the path is replaced
/// by the content hash: identity is content, not location.
pub fn key_args(tool: &str, args: &Value, file_bytes: Option<&[u8]>) -> Value {
    if spec(tool).map(|s| s.file_arg).unwrap_or(false) {
        if let (Value::Obj(map), Some(bytes)) = (args, file_bytes) {
            let mut m: BTreeMap<String, Value> = map.clone();
            m.remove("path");
            m.insert("content_sha256".to_string(), Value::s(&sha256_hex(bytes)));
            return Value::Obj(m);
        }
    }
    args.clone()
}

fn need_str<'a>(args: &'a Value, field: &str) -> Result<&'a str, String> {
    args.get(field)
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("missing string arg '{field}'"))
}

pub fn execute(tool: &str, args: &Value, file_bytes: Option<&[u8]>) -> Result<Value, String> {
    match tool {
        "echo" => Ok(Value::obj(vec![(
            "text",
            Value::s(need_str(args, "text")?),
        )])),
        "upper" => Ok(Value::obj(vec![(
            "text",
            Value::s(&need_str(args, "text")?.to_uppercase()),
        )])),
        "hash_text" => Ok(Value::obj(vec![(
            "sha256",
            Value::s(&sha256_hex(need_str(args, "text")?.as_bytes())),
        )])),
        "sum" => {
            let nums = args
                .get("numbers")
                .and_then(|v| v.as_arr())
                .ok_or("missing array arg 'numbers'")?;
            // Integer-exact path first; fall back to f64 only when needed.
            let mut int_total: i128 = 0;
            let mut all_int = true;
            for n in nums {
                match n.as_i64() {
                    Some(i) => int_total += i as i128,
                    None => {
                        all_int = false;
                        break;
                    }
                }
            }
            if all_int {
                let sum = if int_total >= i64::MIN as i128 && int_total <= i64::MAX as i128 {
                    Value::i(int_total as i64)
                } else {
                    Value::Num(int_total.to_string())
                };
                return Ok(Value::obj(vec![
                    ("sum", sum),
                    ("count", Value::u(nums.len() as u64)),
                ]));
            }
            let mut total = 0.0f64;
            for n in nums {
                total += n.as_f64().ok_or("numbers must be numeric")?;
            }
            Ok(Value::obj(vec![
                ("sum", Value::f(total)),
                ("count", Value::u(nums.len() as u64)),
            ]))
        }
        "analyze_file" => {
            let bytes = file_bytes.ok_or("analyze_file: file not loaded")?;
            Ok(analyze(bytes))
        }
        "count_pattern" => {
            let bytes = file_bytes.ok_or("count_pattern: file not loaded")?;
            let pattern = need_str(args, "pattern")?;
            if pattern.is_empty() {
                return Err("pattern must not be empty".into());
            }
            let pat = pattern.as_bytes();
            let mut count = 0u64;
            if bytes.len() >= pat.len() {
                for w in bytes.windows(pat.len()) {
                    if w == pat {
                        count += 1;
                    }
                }
            }
            Ok(Value::obj(vec![
                ("pattern", Value::s(pattern)),
                ("occurrences", Value::u(count)),
                ("content_sha256", Value::s(&sha256_hex(bytes))),
            ]))
        }
        "hash_file" => {
            let bytes = file_bytes.ok_or("hash_file: file not loaded")?;
            Ok(Value::obj(vec![
                ("sha256", Value::s(&sha256_hex(bytes))),
                ("bytes", Value::u(bytes.len() as u64)),
            ]))
        }
        other => Err(format!("unknown tool '{other}'")),
    }
}

/// The "scan" a cache hit skips: tokenize, word/bigram frequencies, entropy.
/// Output deliberately excludes the path (content identity only), so a
/// cached result is correct for any path with the same content. Ratios are
/// milli-integers, never floats, so outputs hash identically everywhere.
pub fn analyze(bytes: &[u8]) -> Value {
    let text = String::from_utf8_lossy(bytes);
    let mut lines = 0u64;
    let mut longest = 0u64;
    let mut words = 0u64;
    let mut word_chars = 0u64;
    let mut freq: HashMap<&str, u64> = HashMap::new();
    let mut bigrams: HashSet<String> = HashSet::new();
    let mut prev: Option<&str> = None;
    for line in text.lines() {
        lines += 1;
        longest = longest.max(line.chars().count() as u64);
        for w in line.split_whitespace() {
            words += 1;
            word_chars += w.chars().count() as u64;
            *freq.entry(w).or_insert(0) += 1;
            if let Some(p) = prev {
                bigrams.insert(format!("{p} {w}"));
            }
            prev = Some(w);
        }
    }
    let mut top: Vec<(&str, u64)> = freq.iter().map(|(w, c)| (*w, *c)).collect();
    top.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    top.truncate(10);
    let mut byte_counts = [0u64; 256];
    for b in bytes {
        byte_counts[*b as usize] += 1;
    }
    let entropy_milli = if bytes.is_empty() {
        0
    } else {
        let n = bytes.len() as f64;
        let h: f64 = byte_counts
            .iter()
            .filter(|&&c| c > 0)
            .map(|&c| {
                let p = c as f64 / n;
                -p * p.log2()
            })
            .sum();
        (h * 1000.0).round() as u64
    };
    Value::obj(vec![
        ("content_sha256", Value::s(&sha256_hex(bytes))),
        ("bytes", Value::u(bytes.len() as u64)),
        ("lines", Value::u(lines)),
        ("words", Value::u(words)),
        ("unique_words", Value::u(freq.len() as u64)),
        ("unique_bigrams", Value::u(bigrams.len() as u64)),
        ("longest_line_chars", Value::u(longest)),
        (
            "avg_word_chars_milli",
            Value::u((word_chars * 1000).checked_div(words).unwrap_or(0)),
        ),
        ("byte_entropy_milli", Value::u(entropy_milli)),
        (
            "top_words",
            Value::Arr(
                top.iter()
                    .map(|(w, c)| Value::obj(vec![("word", Value::s(w)), ("count", Value::u(*c))]))
                    .collect(),
            ),
        ),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_is_content_addressed_not_path_addressed() {
        let content = b"same bytes, different home";
        let a = crate::json::parse(r#"{"path":"/tmp/one.txt"}"#).unwrap();
        let b = crate::json::parse(r#"{"path":"/elsewhere/two.txt"}"#).unwrap();
        assert_eq!(
            key_args("analyze_file", &a, Some(content)),
            key_args("analyze_file", &b, Some(content))
        );
        assert_ne!(
            key_args("analyze_file", &a, Some(content)),
            key_args("analyze_file", &a, Some(b"edited"))
        );
    }

    #[test]
    fn analyze_is_deterministic() {
        let a = analyze(b"one two two\nthree three three\n");
        assert_eq!(a, analyze(b"one two two\nthree three three\n"));
        assert_eq!(a.get("words").unwrap().as_u64(), Some(6));
        assert_eq!(a.get("unique_words").unwrap().as_u64(), Some(3));
    }

    #[test]
    fn sum_is_integer_exact() {
        let args = crate::json::parse(r#"{"numbers":[9007199254740993,1]}"#).unwrap();
        let out = execute("sum", &args, None).unwrap();
        assert_eq!(out.get("sum").unwrap().to_canonical(), "9007199254740994");
    }
}
