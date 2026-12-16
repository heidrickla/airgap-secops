//! One shipped dashboard per crown-jewel source, in the shape `PUT
//! /api/dashboards/{id}` takes. The server installs each once, under an id
//! starting `crown-`, and never overwrites it, so an analyst's edits stay.

use serde_json::{Value, json};

pub struct Dashboard {
    pub id: &'static str,
    pub name: &'static str,
    pub panels: Vec<Value>,
}

/// (title, query, range, viz, width of 12, height).
type P = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    u8,
    u8,
);

fn panels(list: &[P]) -> Vec<Value> {
    list.iter()
        .enumerate()
        .map(|(i, (title, query, range, viz, w, h))| {
            json!({"id": format!("p{}", i + 1), "title": title, "query": query, "range": range, "viz": viz, "w": w, "h": h})
        })
        .collect()
}

pub fn dashboards() -> Vec<Dashboard> {
    vec![
        Dashboard {
            id: "crown-vault",
            name: "Crown: vault broker and store",
            panels: panels(&[
                (
                    "Broker calls",
                    "kind=vault-broker vault.event=run | stats count",
                    "-24h",
                    "stat",
                    3,
                    2,
                ),
                (
                    "Refusals",
                    "kind=vault-broker vault.event=refused | stats count",
                    "-24h",
                    "stat",
                    3,
                    2,
                ),
                (
                    "Store logins outside the broker",
                    "kind=vaultwarden vault.via_broker=false | stats count",
                    "-7d",
                    "stat",
                    3,
                    2,
                ),
                (
                    "New certificates",
                    "kind=vault-broker crown.new_cert=true | stats dc(vault.cert) as certificates",
                    "-7d",
                    "stat",
                    3,
                    2,
                ),
                (
                    "Calls and refusals per hour",
                    "kind=vault-broker (vault.event=run OR vault.event=refused) | timechart span=1h count by vault.event",
                    "-24h",
                    "line",
                    8,
                    3,
                ),
                (
                    "Top operations",
                    "kind=vault-broker vault.event=run | top 10 vault.op",
                    "-24h",
                    "bar",
                    4,
                    3,
                ),
                (
                    "Clients",
                    "kind=vault-broker vault.event=run | stats count, dc(vault.op) as operations, latest(_time) as last by vault.client, vault.tier | sort -count",
                    "-7d",
                    "table",
                    6,
                    3,
                ),
                (
                    "Refusals by client and class",
                    "kind=vault-broker vault.event=refused | stats count by vault.client, vault.code, vault.op | sort -count",
                    "-7d",
                    "table",
                    6,
                    3,
                ),
                (
                    "Off-hours and first-seen calls",
                    "kind=vault-broker (crown.off_hours=true OR crown.new_op=true OR crown.new_cert=true) | table _time, vault.client, vault.session, vault.op, crown.local_hour, crown.new_op, crown.new_cert",
                    "-7d",
                    "table",
                    12,
                    3,
                ),
                (
                    "Vaultwarden logins",
                    "kind=vaultwarden | stats count, latest(_time) as last by action, user, src_ip, vault.via_broker | sort -count",
                    "-7d",
                    "table",
                    12,
                    3,
                ),
            ]),
        },
        Dashboard {
            id: "crown-forge",
            name: "Crown: forge",
            panels: panels(&[
                (
                    "Sign-ins",
                    "kind=forge forge.event=login | stats count",
                    "-24h",
                    "stat",
                    3,
                    2,
                ),
                (
                    "Failed sign-ins",
                    "kind=forge action=login_failure | stats count",
                    "-24h",
                    "stat",
                    3,
                    2,
                ),
                (
                    "Keys and tokens added",
                    "kind=forge (forge.event=key_added OR forge.event=ssh_key_added OR forge.event=gpg_key_added OR forge.event=deploy_key_added OR forge.event=token_created) | stats count",
                    "-7d",
                    "stat",
                    3,
                    2,
                ),
                (
                    "Force pushes",
                    "kind=forge forge.event=force_push | stats count",
                    "-7d",
                    "stat",
                    3,
                    2,
                ),
                (
                    "Changes",
                    "kind=forge action=config_change | table _time, user, src_ip, forge.event, forge.repo, url.path",
                    "-7d",
                    "table",
                    12,
                    4,
                ),
                (
                    "Pushes",
                    "kind=forge action=push | table _time, user, forge.repo, forge.branch, forge.forced, forge.old, forge.new",
                    "-7d",
                    "table",
                    12,
                    3,
                ),
                (
                    "Requests per hour",
                    "kind=forge | timechart span=1h count",
                    "-24h",
                    "line",
                    6,
                    3,
                ),
                (
                    "Failed sign-ins by address",
                    "kind=forge action=login_failure | stats count by src_ip",
                    "-7d",
                    "pie",
                    6,
                    3,
                ),
                (
                    "Users and addresses",
                    "kind=forge user=* | stats count, latest(_time) as last by user, src_ip | sort -count",
                    "-7d",
                    "table",
                    12,
                    3,
                ),
            ]),
        },
        Dashboard {
            id: "crown-vsphere",
            name: "Crown: vCenter and ESXi",
            panels: panels(&[
                (
                    "vCenter logins",
                    "kind=vcenter vcenter.event=login | stats count",
                    "-24h",
                    "stat",
                    3,
                    2,
                ),
                (
                    "Failed logins",
                    "(kind=vcenter OR kind=esxi) action=login_failure | stats count",
                    "-24h",
                    "stat",
                    3,
                    2,
                ),
                (
                    "Sensitive VM operations",
                    "kind=vcenter vcenter.sensitive=true | stats count",
                    "-7d",
                    "stat",
                    3,
                    2,
                ),
                (
                    "ESXi shell and SSH",
                    "kind=esxi (esxi.event=shell_session OR esxi.event=ssh_session OR esxi.event=shell_command) | stats count",
                    "-7d",
                    "stat",
                    3,
                    2,
                ),
                (
                    "Role and permission changes",
                    "kind=vcenter (vcenter.event=role_change OR vcenter.event=permission_change) | table _time, user, vcenter.type, vcenter.role, vcenter.principal, vcenter.entity, message",
                    "-7d",
                    "table",
                    12,
                    3,
                ),
                (
                    "Sensitive VM power, snapshots and consoles",
                    "kind=vcenter vcenter.sensitive=true | table _time, user, src_ip, vcenter.vm, vcenter.event, vcenter.power, vcenter.snapshot_op",
                    "-7d",
                    "table",
                    12,
                    3,
                ),
                (
                    "Host SSH, shell and lockdown",
                    "(kind=vcenter OR kind=esxi) (vcenter.event=host_ssh_enabled OR vcenter.event=host_shell_enabled OR vcenter.event=lockdown_disabled OR esxi.service=* OR esxi.lockdown=*) | table _time, host, user, message",
                    "-7d",
                    "table",
                    6,
                    3,
                ),
                (
                    "ESXi shell commands",
                    "kind=esxi esxi.event=shell_command | table _time, host, user, esxi.command",
                    "-7d",
                    "table",
                    6,
                    3,
                ),
                (
                    "vCenter events per hour",
                    "kind=vcenter | timechart span=1h count by vcenter.event",
                    "-24h",
                    "line",
                    12,
                    3,
                ),
            ]),
        },
        Dashboard {
            id: "crown-homeassistant",
            name: "Crown: Home Assistant",
            panels: panels(&[
                (
                    "Failed logins",
                    "kind=homeassistant action=login_failure | stats count",
                    "-24h",
                    "stat",
                    4,
                    2,
                ),
                (
                    "Banned addresses",
                    "kind=homeassistant ha.event=ip_banned | stats dc(src_ip) as addresses",
                    "-7d",
                    "stat",
                    4,
                    2,
                ),
                (
                    "Users, tokens and integrations added",
                    "kind=homeassistant (ha.event=user_added OR ha.event=token_created OR ha.event=integration_added) | stats count",
                    "-7d",
                    "stat",
                    4,
                    2,
                ),
                (
                    "Failed logins per hour",
                    "kind=homeassistant action=login_failure | timechart span=1h count",
                    "-24h",
                    "line",
                    6,
                    3,
                ),
                (
                    "Failed logins by address",
                    "kind=homeassistant action=login_failure | stats count, latest(_time) as last by src_ip | sort -count",
                    "-7d",
                    "table",
                    6,
                    3,
                ),
                (
                    "Auth and configuration changes",
                    "kind=homeassistant ha.event=* | table _time, ha.event, user, ha.target_user, ha.integration, src_ip",
                    "-7d",
                    "table",
                    12,
                    3,
                ),
            ]),
        },
        Dashboard {
            id: "crown-cloudflare",
            name: "Crown: Cloudflare",
            panels: panels(&[
                (
                    "Access allowed",
                    "kind=cloudflare cloudflare.event=access_login | stats count",
                    "-24h",
                    "stat",
                    4,
                    2,
                ),
                (
                    "Access denied",
                    "kind=cloudflare cloudflare.event=access_denied | stats count",
                    "-24h",
                    "stat",
                    4,
                    2,
                ),
                (
                    "Account changes",
                    "kind=cloudflare cloudflare.stream=audit | stats count",
                    "-7d",
                    "stat",
                    4,
                    2,
                ),
                (
                    "Access per hour",
                    "kind=cloudflare cloudflare.stream=access | timechart span=1h count by cloudflare.event",
                    "-24h",
                    "line",
                    6,
                    3,
                ),
                (
                    "Denied by user and address",
                    "kind=cloudflare cloudflare.event=access_denied | stats count by user, src_ip, cloudflare.app, cloudflare.country | sort -count",
                    "-7d",
                    "table",
                    6,
                    3,
                ),
                (
                    "Tunnel, DNS and Access changes",
                    "kind=cloudflare cloudflare.stream=audit | table _time, user, src_ip, cloudflare.event, cloudflare.action_type, cloudflare.resource_type, cloudflare.resource_name",
                    "-7d",
                    "table",
                    12,
                    3,
                ),
            ]),
        },
        Dashboard {
            id: "crown-linux",
            name: "Crown: Linux hosts",
            panels: panels(&[
                (
                    "SSH logins",
                    "kind=sshd action=login_success | stats count",
                    "-24h",
                    "stat",
                    3,
                    2,
                ),
                (
                    "Failed logins",
                    "(kind=sshd OR kind=pam) action=login_failure | stats count",
                    "-24h",
                    "stat",
                    3,
                    2,
                ),
                (
                    "Accounts locked",
                    "kind=pam action=account_locked | stats count",
                    "-7d",
                    "stat",
                    3,
                    2,
                ),
                (
                    "Logins on crown hosts",
                    "tags=\"crown:host\" action=login_success | stats count",
                    "-24h",
                    "stat",
                    3,
                    2,
                ),
                (
                    "Failed logins per hour by host",
                    "(kind=sshd OR kind=pam) action=login_failure | timechart span=1h count by host",
                    "-24h",
                    "line",
                    12,
                    3,
                ),
                (
                    "sudo by user and host",
                    "kind=sudo | stats count by user, host | sort -count",
                    "-7d",
                    "table",
                    6,
                    3,
                ),
                (
                    "Keys and units",
                    "(file.path=*authorized_keys OR action=service_enabled) | table _time, host, user, action, file.path, systemd.unit",
                    "-7d",
                    "table",
                    6,
                    3,
                ),
            ]),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sources::SOURCES;

    #[test]
    fn every_source_has_its_dashboard_and_panels_are_well_formed() {
        let ds = dashboards();
        for s in SOURCES {
            assert!(
                ds.iter().any(|d| d.id == s.dashboard),
                "{} has no dashboard",
                s.id
            );
        }
        for d in &ds {
            assert!(d.id.starts_with("crown-"));
            assert!(!d.panels.is_empty() && d.panels.len() <= 50);
            for p in &d.panels {
                assert!(
                    ["table", "line", "bar", "stat", "pie"].contains(&p["viz"].as_str().unwrap())
                );
                assert!(
                    [3, 4, 6, 8, 12].contains(&p["w"].as_u64().unwrap()),
                    "{}",
                    p["title"]
                );
            }
        }
    }
}
