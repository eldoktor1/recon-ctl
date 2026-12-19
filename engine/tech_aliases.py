"""Technology signals shared by the vuln feed (scripts/recon_vuln_feed.sh) and the advisory
watcher (tools/advisory_watch.py): one list, so an advisory and a CVE record for the same product
land on the same hosts. A signal is matched against advisory text (product, vendor, title,
summary, package names); vuln_targets.jsonl maps each signal to our in-scope hosts."""
from __future__ import annotations

import re

TECH_ALIASES = {
    "tech:jenkins": ["jenkins"],
    "tech:teamcity": ["teamcity"],
    "tech:gitlab": ["gitlab"],
    "tech:gitea": ["gitea", "gogs"],
    "tech:confluence": ["confluence", "atlassian confluence"],
    "tech:jira": ["jira", "atlassian jira"],
    "tech:grafana": ["grafana"],
    "tech:kibana": ["kibana"],
    "tech:prometheus": ["prometheus"],
    "tech:zabbix": ["zabbix"],
    "tech:phpmyadmin": ["phpmyadmin", "phpmyadmin"],
    "tech:adminer": ["adminer"],
    "tech:es-exposed": ["elasticsearch", "elastic search"],
    "tech:minio": ["minio"],
    "tech:docker-registry": ["docker registry"],
    "tech:k8s-dashboard": ["kubernetes dashboard", "kubernetes"],
    "tech:argocd": ["argocd", "argo cd"],
    "tech:rancher": ["rancher"],
    "tech:portainer": ["portainer"],
    "tech:struts": ["struts", "apache struts"],
    "tech:weblogic": ["weblogic", "oracle weblogic"],
    "tech:websphere": ["websphere", "ibm websphere"],
    "tech:tomcat-manager": ["tomcat", "apache tomcat"],
    "tech:coldfusion": ["coldfusion", "cold fusion"],
    "tech:thinkphp": ["thinkphp"],
    "tech:citrix": ["citrix", "netscaler", "adc gateway"],
    "tech:fortinet": ["fortinet", "fortios", "fortigate", "fortiweb", "fortisandbox"],
    "tech:ivanti-pulse": ["ivanti", "pulse secure", "connect secure"],
    "tech:vmware": ["vmware", "vcenter", "vsphere", "esxi"],
    "tech:f5-bigip": ["f5", "big-ip", "bigip"],
    "tech:paloalto": ["palo alto", "pan-os", "globalprotect"],
    "tech:wordpress": ["wordpress"],
    "tech:drupal": ["drupal"],
    "tech:joomla": ["joomla"],
    "tech:magento": ["magento", "adobe commerce"],
    "tech:sitecore": ["sitecore"],
    "tech:aem": ["adobe experience manager", "aem"],
    "tech:liferay": ["liferay"],
    "tech:laravel-debug": ["laravel"],
    "tech:django-debug": ["django"],
    "tech:spring-actuator": ["spring boot", "spring framework"],
    "tech:rails": ["ruby on rails", "rails"],
    "tech:nextjs": ["next.js", "nextjs"],
    "tech:manageengine": ["manageengine", "servicedesk plus", "desktop central", "endpoint central"],
    "tech:solr": ["apache solr", "solr"],
    "tech:airflow": ["airflow", "apache airflow"],
    "tech:moveit": ["moveit"],
    "tech:nexus": ["sonatype nexus", "nexus repository"],
    "tech:artifactory": ["artifactory", "jfrog"],
    "tech:glpi": ["glpi"],
    "tech:exchange-owa": ["exchange server", "outlook web", "owa"],
    "tech:activemq": ["activemq", "active mq"],
    "tech:sharepoint": ["sharepoint", "microsoft sharepoint"],
    "tech:vite": ["vite"],
}


_RX: dict[str, re.Pattern] = {}


def signals_for(text: str) -> list[str]:
    """Whole-word match, so short aliases ("f5", "aem", "owa", "vite") do not fire inside other
    words or hashes the way a substring test does."""
    t = (text or "").lower()
    out = set()
    for sig, aliases in TECH_ALIASES.items():
        rx = _RX.get(sig)
        if rx is None:
            rx = _RX[sig] = re.compile(r"(?<![a-z0-9])(?:" + "|".join(re.escape(a) for a in aliases) + r")(?![a-z0-9])")
        if rx.search(t):
            out.add(sig)
    return sorted(out)


# Vulnerable package (GHSA "ecosystem:name", lower-case) -> signal. For an advisory that names its
# packages this is the match, not the prose: "TastyIgniter (a Laravel app) has an RCE" must not
# land on every Laravel host, and "django CMS" is not Django.
PACKAGE_SIGNALS: list[tuple[str, str]] = [
    ("pip:django", "tech:django-debug"),
    ("npm:next", "tech:nextjs"),
    ("npm:vite", "tech:vite"),
    ("rubygems:rails", "tech:rails"), ("rubygems:railties", "tech:rails"), ("rubygems:actionpack", "tech:rails"),
    ("rubygems:actionview", "tech:rails"), ("rubygems:activestorage", "tech:rails"),
    ("rubygems:activerecord", "tech:rails"), ("rubygems:activesupport", "tech:rails"),
    ("composer:laravel/framework", "tech:laravel-debug"),
    ("composer:drupal/core", "tech:drupal"), ("composer:drupal/drupal", "tech:drupal"),
    ("composer:magento/", "tech:magento"), ("composer:joomla/joomla-cms", "tech:joomla"),
    ("composer:phpmyadmin/phpmyadmin", "tech:phpmyadmin"), ("composer:glpi/glpi", "tech:glpi"),
    ("composer:topthink/framework", "tech:thinkphp"), ("composer:vrana/adminer", "tech:adminer"),
    ("maven:org.springframework.boot:", "tech:spring-actuator"), ("maven:org.springframework:", "tech:spring-actuator"),
    ("maven:org.springframework.security:", "tech:spring-actuator"),
    ("maven:org.apache.struts", "tech:struts"), ("maven:org.apache.tomcat", "tech:tomcat-manager"),
    ("maven:org.apache.solr", "tech:solr"), ("maven:org.apache.activemq", "tech:activemq"),
    ("maven:org.jenkins-ci", "tech:jenkins"), ("maven:com.liferay", "tech:liferay"),
    ("pip:apache-airflow", "tech:airflow"),
    ("go:github.com/grafana/grafana", "tech:grafana"), ("go:github.com/minio/minio", "tech:minio"),
    ("go:github.com/argoproj/argo-cd", "tech:argocd"), ("go:github.com/portainer/", "tech:portainer"),
    ("go:github.com/rancher/rancher", "tech:rancher"), ("go:code.gitea.io/gitea", "tech:gitea"),
    ("go:github.com/go-gitea/gitea", "tech:gitea"), ("go:github.com/prometheus/prometheus", "tech:prometheus"),
]


def signals_for_packages(pkgs: list[str]) -> list[str]:
    """pkgs as "ecosystem:name". Exact name, or prefix where the table entry ends in '/' or ':'."""
    out = set()
    for p in pkgs:
        p = p.lower()
        for key, sig in PACKAGE_SIGNALS:
            if p == key or (key.endswith(("/", ":")) and p.startswith(key)) or p.startswith(key + "."):
                out.add(sig)
    return sorted(out)
