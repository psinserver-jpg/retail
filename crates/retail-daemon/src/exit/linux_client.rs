use std::{fs, path::Path};

use anyhow::{Context, Result};

use super::{BYPASS_MARK, run};

const TABLE: &str = "5254";
const PRIO_MAIN: &str = "5210";
// Let specific routes from policy tables such as Tailscale's (5270) run
// before this default. Keep the earlier main-table rule for on-link routes.
const PRIO_TUNNEL: &str = "5330";
const OLD_PRIO_TUNNEL: &str = "5230";
// Label routes and rules so cleanup can distinguish them from other policy.
const PROTOCOL: &str = "242";
const TUN_METRIC: &str = "50";
const FALLBACK_METRIC: &str = "32767";
const CONNMARK_COMMENT: &str = "retail-exit-client";
const SRC_VALID_MARK_PATH: &str = "/proc/sys/net/ipv4/conf/all/src_valid_mark";

pub(super) struct Routes {
    restore_src_valid_mark: bool,
}

pub(super) fn cleanup_stale() {
    Routes::clear_policy();
    Routes::clear_connmark();
}

impl Routes {
    pub(super) fn activate(tun: &str) -> Result<Self> {
        let mut routes = Self {
            restore_src_valid_mark: false,
        };
        // Reclaim rules left by a process that exited without dropping Routes.
        cleanup_stale();
        if let Err(e) = routes.install_connmark() {
            Self::clear_connmark();
            tracing::warn!("could not configure reply marks for strict rp_filter: {e:#}");
        }
        Self::unreachable_default("-4", "add")?;
        run(
            "ip",
            &[
                "-4", "route", "add", "default", "dev", tun, "table", TABLE, "metric", TUN_METRIC,
                "proto", PROTOCOL,
            ],
        )?;
        Self::main_rule("-4", "add")?;
        Self::tunnel_rule("-4", "add", PRIO_TUNNEL)?;

        // Install the IPv6 block even when IPv6 is temporarily disabled on interfaces.
        // Kernels without IPv6 have no /proc/net/if_inet6 and cannot add these routes.
        match Self::unreachable_default("-6", "add") {
            Ok(()) => {
                Self::main_rule("-6", "add")?;
                Self::tunnel_rule("-6", "add", PRIO_TUNNEL)?;
            }
            Err(e) if Path::new("/proc/net/if_inet6").exists() => return Err(e),
            Err(_) => {}
        }
        Ok(routes)
    }

    // The IPv4 entry remains after the kernel deletes routes tied to a lost TUN
    // device. It prevents the policy lookup from falling through to the uplink.
    fn unreachable_default(family: &str, action: &str) -> Result<()> {
        run(
            "ip",
            &[
                family,
                "route",
                action,
                "unreachable",
                "default",
                "table",
                TABLE,
                "metric",
                FALLBACK_METRIC,
                "proto",
                PROTOCOL,
            ],
        )
    }

    fn main_rule(family: &str, action: &str) -> Result<()> {
        run(
            "ip",
            &[
                family,
                "rule",
                action,
                "table",
                "main",
                "suppress_prefixlength",
                "0",
                "priority",
                PRIO_MAIN,
                "protocol",
                PROTOCOL,
            ],
        )
    }

    fn tunnel_rule(family: &str, action: &str, priority: &str) -> Result<()> {
        let mark = format!("{BYPASS_MARK:#x}");
        run(
            "ip",
            &[
                family, "rule", action, "not", "fwmark", &mark, "table", TABLE, "priority",
                priority, "protocol", PROTOCOL,
            ],
        )
    }

    fn clear_policy() {
        for family in ["-4", "-6"] {
            let _ = Self::tunnel_rule(family, "del", PRIO_TUNNEL);
            let _ = Self::tunnel_rule(family, "del", OLD_PRIO_TUNNEL);
            let _ = Self::main_rule(family, "del");
            let _ = Self::unreachable_default(family, "del");
        }
        let _ = run(
            "ip",
            &[
                "-4", "route", "del", "unicast", "default", "table", TABLE, "metric", TUN_METRIC,
                "proto", PROTOCOL,
            ],
        );
    }

    fn output_mark(action: &str) -> Result<()> {
        let mark = format!("{BYPASS_MARK:#x}");
        run(
            "iptables",
            &[
                "-t",
                "mangle",
                action,
                "OUTPUT",
                "-m",
                "mark",
                "--mark",
                &mark,
                "-m",
                "comment",
                "--comment",
                CONNMARK_COMMENT,
                "-j",
                "CONNMARK",
                "--save-mark",
            ],
        )
    }

    fn reply_mark(action: &str) -> Result<()> {
        let mark = format!("{BYPASS_MARK:#x}");
        run(
            "iptables",
            &[
                "-t",
                "mangle",
                action,
                "PREROUTING",
                "-m",
                "connmark",
                "--mark",
                &mark,
                "-m",
                "conntrack",
                "--ctdir",
                "REPLY",
                "-m",
                "comment",
                "--comment",
                CONNMARK_COMMENT,
                "-j",
                "CONNMARK",
                "--restore-mark",
            ],
        )
    }

    fn install_connmark(&mut self) -> Result<()> {
        Self::output_mark("-I")?;
        Self::reply_mark("-I")?;

        // Reverse-path filtering must use the mark restored above on daemon replies.
        let value = fs::read_to_string(SRC_VALID_MARK_PATH).context("reading src_valid_mark")?;
        if value.trim() == "0" {
            run("sysctl", &["-qw", "net.ipv4.conf.all.src_valid_mark=1"])?;
            self.restore_src_valid_mark = true;
        }
        Ok(())
    }

    fn clear_connmark() {
        while Self::reply_mark("-D").is_ok() {}
        while Self::output_mark("-D").is_ok() {}
    }
}

impl Drop for Routes {
    fn drop(&mut self) {
        cleanup_stale();
        if self.restore_src_valid_mark
            && let Err(e) = run("sysctl", &["-qw", "net.ipv4.conf.all.src_valid_mark=0"])
        {
            tracing::warn!("could not restore src_valid_mark: {e:#}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{env, fs, process::Command};

    const TEST_NAMESPACE: &str = "RETAIL_EXIT_TEST_PARENT_NETNS";

    fn isolated(name: &str, test: impl FnOnce()) {
        let netns = fs::read_link("/proc/self/ns/net").unwrap();
        if let Some(parent) = env::var_os(TEST_NAMESPACE) {
            assert_ne!(netns.as_os_str(), parent);
            test();
            return;
        }
        let (_, module) = module_path!().split_once("::").unwrap();
        let output = Command::new("unshare")
            .args(["--net", "--"])
            .arg(env::current_exe().unwrap())
            .args(["--ignored", "--exact", &format!("{module}::{name}")])
            .env(TEST_NAMESPACE, netns)
            .output()
            .unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn setup_uplink() {
        ip(&["link", "add", "uplink", "type", "dummy"]);
        ip(&["link", "set", "uplink", "up"]);
        ip(&["addr", "add", "192.0.2.2/24", "dev", "uplink"]);
        ip(&["route", "add", "default", "via", "192.0.2.1"]);
        ip(&["tuntap", "add", "dev", "retail0", "mode", "tun"]);
        ip(&["link", "set", "retail0", "up"]);
        ip(&["addr", "add", "10.23.42.2/24", "dev", "retail0"]);
    }

    fn command_output(program: &str, args: &[&str]) -> String {
        let output = Command::new(program).args(args).output().unwrap();
        assert!(
            output.status.success(),
            "{program} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    fn ip(args: &[&str]) -> String {
        command_output("ip", args)
    }

    #[test]
    #[ignore = "requires unshare, CAP_SYS_ADMIN, CAP_NET_ADMIN, and /dev/net/tun"]
    fn tun_loss_keeps_ordinary_traffic_off_the_uplink() {
        isolated("tun_loss_keeps_ordinary_traffic_off_the_uplink", || {
            setup_uplink();
            // An independent split tunnel looks up its own table before the
            // default exit (as Tailscale does with its table 52).
            let split = "100.100.100.100";
            ip(&["link", "add", "split", "type", "dummy"]);
            ip(&["link", "set", "split", "up"]);
            ip(&["route", "add", split, "dev", "split", "table", "52"]);
            ip(&["rule", "add", "table", "52", "priority", "5270"]);
            let routes = Routes::activate("retail0").unwrap();
            let dest = "203.0.113.8";
            let mark = format!("{BYPASS_MARK:#x}");
            assert!(ip(&["route", "get", dest]).contains("dev retail0"));
            assert!(ip(&["route", "get", split]).contains("dev split"));
            assert!(ip(&["route", "get", "192.0.2.5"]).contains("dev uplink"));
            ip(&["tuntap", "del", "dev", "retail0", "mode", "tun"]);

            let lookup = Command::new("ip")
                .args(["route", "get", dest])
                .output()
                .unwrap();
            assert!(!lookup.status.success(), "{lookup:?}");
            assert!(ip(&["route", "get", split]).contains("dev split"));
            assert!(ip(&["route", "get", dest, "mark", &mark]).contains("dev uplink"));

            drop(routes);
            assert!(ip(&["route", "get", dest]).contains("dev uplink"));
        });
    }

    #[test]
    #[ignore = "requires unshare, CAP_SYS_ADMIN, CAP_NET_ADMIN, iptables, and /dev/net/tun"]
    fn exit_cleanup_preserves_other_policy_and_restores_src_valid_mark() {
        isolated(
            "exit_cleanup_preserves_other_policy_and_restores_src_valid_mark",
            || {
                setup_uplink();
                ip(&[
                    "rule",
                    "add",
                    "from",
                    "192.0.2.2/32",
                    "table",
                    "123",
                    "priority",
                    "5210",
                ]);
                ip(&[
                    "route",
                    "add",
                    "198.51.100.7/32",
                    "dev",
                    "uplink",
                    "table",
                    "5254",
                ]);
                let original_rules = ip(&["rule", "show"]);
                let original_routes = ip(&["route", "show", "table", "5254"]);
                let existing_connmark = [
                    "-t",
                    "mangle",
                    "-A",
                    "PREROUTING",
                    "-j",
                    "CONNMARK",
                    "--restore-mark",
                ];
                run("iptables", &existing_connmark).unwrap();
                let prerouting = ["-t", "mangle", "-S", "PREROUTING"];
                let output = ["-t", "mangle", "-S", "OUTPUT"];
                let original_prerouting = command_output("iptables", &prerouting);
                let original_output = command_output("iptables", &output);
                run("sysctl", &["-qw", "net.ipv4.conf.all.src_valid_mark=0"]).unwrap();

                let routes = Routes::activate("retail0").unwrap();
                assert_eq!(fs::read_to_string(SRC_VALID_MARK_PATH).unwrap().trim(), "1");
                drop(routes);

                assert_eq!(ip(&["rule", "show"]), original_rules);
                assert_eq!(ip(&["route", "show", "table", "5254"]), original_routes);
                assert_eq!(command_output("iptables", &prerouting), original_prerouting);
                assert_eq!(command_output("iptables", &output), original_output);
                assert_eq!(fs::read_to_string(SRC_VALID_MARK_PATH).unwrap().trim(), "0");
            },
        );
    }

    #[test]
    #[ignore = "requires unshare, CAP_SYS_ADMIN, CAP_NET_ADMIN, and /dev/net/tun"]
    fn startup_reaps_stale_exit_policy() {
        isolated("startup_reaps_stale_exit_policy", || {
            setup_uplink();
            let original_rules = ip(&["rule", "show"]);
            let original_v6_rules = ip(&["-6", "rule", "show"]);
            for family in ["-4", "-6"] {
                Routes::tunnel_rule(family, "add", OLD_PRIO_TUNNEL).unwrap();
            }
            let routes = Routes::activate("retail0").unwrap();
            for family in ["-4", "-6"] {
                assert!(!ip(&[family, "rule", "show"]).contains(OLD_PRIO_TUNNEL));
            }
            assert!(ip(&["route", "get", "203.0.113.8"]).contains("dev retail0"));
            std::mem::forget(routes);

            cleanup_stale();
            assert_eq!(ip(&["rule", "show"]), original_rules);
            assert_eq!(ip(&["-6", "rule", "show"]), original_v6_rules);
            assert!(ip(&["route", "get", "203.0.113.8"]).contains("dev uplink"));
        });
    }
}
