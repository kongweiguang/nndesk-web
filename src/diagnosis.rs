//! 浏览器端链路诊断归因、代理直连规则与单机预检包构造。
//!
//! 设计原因：从 `codec.rs` 拆出非热路径的诊断/排障提示词封装，使 `codec.rs` 严格保持
//! `<= 500` 行并聚焦线缆编解码与分片重组；`codec.rs` 继续 `pub use` 以保持 API 100% 兼容。
//!
//! @author kongweiguang

use nndesk_proto::{
    AiPromptRole, LinkDiagReport, LinkDiagnosis, LocalEnvDiagnosis, NatTopologyKind,
    PeerNetEnvSnapshot, ProxyRuleFlavor, build_ai_troubleshoot_prompt,
    build_local_ai_troubleshoot_prompt, build_proxy_direct_rules, diagnose_link,
    diagnose_local_env,
};
use serde::{Deserialize, Serialize};

/// 使用领域层 8 分支白话归因树评估链路诊断报告，并同步生成代理规则与双角色 AI 排障提示词。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WebDiagnosisBundle {
    pub diagnosis: LinkDiagnosis,
    pub clash_rules: String,
    pub surge_rules: String,
    pub sing_box_rules: String,
    pub ai_prompt_agent: String,
    pub ai_prompt_chat: String,
}

/// 基于 `LinkDiagReport` 与服务器/中继列表一次性生成完整白话诊断与排障包，供 Web 网络详情浮层展示。
pub fn evaluate_web_diagnosis(report: &LinkDiagReport, endpoints: &[String]) -> WebDiagnosisBundle {
    let diagnosis = diagnose_link(report);
    let clash_rules = build_proxy_direct_rules(ProxyRuleFlavor::ClashMihomo, endpoints);
    let surge_rules = build_proxy_direct_rules(ProxyRuleFlavor::Surge, endpoints);
    let sing_box_rules = build_proxy_direct_rules(ProxyRuleFlavor::SingBox, endpoints);
    let ai_prompt_agent = build_ai_troubleshoot_prompt(
        AiPromptRole::Agent,
        report,
        &diagnosis,
        endpoints,
        "Web 浏览器",
    );
    let ai_prompt_chat = build_ai_troubleshoot_prompt(
        AiPromptRole::Chat,
        report,
        &diagnosis,
        endpoints,
        "Web 浏览器",
    );
    WebDiagnosisBundle {
        diagnosis,
        clash_rules,
        surge_rules,
        sing_box_rules,
        ai_prompt_agent,
        ai_prompt_chat,
    }
}

/// 浏览器单机网络预检包（未连接远端被控主机时使用领域层单机真值，零伪造对端结论）。
#[derive(Clone, Debug, Serialize)]
pub struct WebLocalDiagnosisBundle {
    pub diagnosis: LocalEnvDiagnosis,
    pub clash_rules: String,
    pub surge_rules: String,
    pub sing_box_rules: String,
    pub ai_prompt_agent: String,
    pub ai_prompt_chat: String,
}

/// 基于本机网络快照与探测态生成单机预检结论与单端 AI 排障提示词，严禁套用双端 `diagnose_link` 伪造对端故障。
pub fn evaluate_web_local_diagnosis(
    env: &PeerNetEnvSnapshot,
    probed: bool,
    endpoints: &[String],
) -> WebLocalDiagnosisBundle {
    let diagnosis = diagnose_local_env(env, probed);
    let clash_rules = build_proxy_direct_rules(ProxyRuleFlavor::ClashMihomo, endpoints);
    let surge_rules = build_proxy_direct_rules(ProxyRuleFlavor::Surge, endpoints);
    let sing_box_rules = build_proxy_direct_rules(ProxyRuleFlavor::SingBox, endpoints);
    let ai_prompt_agent = build_local_ai_troubleshoot_prompt(
        AiPromptRole::Agent,
        env,
        &diagnosis,
        endpoints,
        "Web 浏览器",
    );
    let ai_prompt_chat = build_local_ai_troubleshoot_prompt(
        AiPromptRole::Chat,
        env,
        &diagnosis,
        endpoints,
        "Web 浏览器",
    );
    WebLocalDiagnosisBundle {
        diagnosis,
        clash_rules,
        surge_rules,
        sing_box_rules,
        ai_prompt_agent,
        ai_prompt_chat,
    }
}

/// 浏览器本地环境快照构造函数（浏览器沙箱不直接接触网卡/TUN，固定标注为 Web 环境）。
pub fn default_browser_net_env() -> PeerNetEnvSnapshot {
    PeerNetEnvSnapshot {
        nat_kind: NatTopologyKind::Unknown,
        has_global_ipv6: false,
        tun_interface: None,
        proxy_detected: false,
        hw_encode: false,
        capture_backend: "browser".to_owned(),
        missing_permissions: Vec::new(),
    }
}
