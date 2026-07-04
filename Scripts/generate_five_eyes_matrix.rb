#!/usr/bin/env ruby
# frozen_string_literal: true

require "csv"
require "json"
require "yaml"
require "fileutils"

ROOT = File.expand_path("..", __dir__)
DOCS_DIR = File.join(ROOT, "docs")
MATRIX_CSV = File.join(DOCS_DIR, "five-eyes-macos-coverage-matrix.csv")
SUMMARY_MD = File.join(DOCS_DIR, "five-eyes-macos-coverage-matrix.md")

MSCP_ROOT = File.join(ROOT, "work", "macos_security")
MSCP_BASELINES = File.join(MSCP_ROOT, "src", "mscp", "data", "baselines", "macos")
MSCP_RULES = File.join(MSCP_ROOT, "src", "mscp", "data", "rules")
ISM_ROOT = File.join(ROOT, "work", "ism-oscal")

SOURCE_URLS = {
  "AU-ASD-E8-ML3" => "https://github.com/AustralianCyberSecurityCentre/ism-oscal",
  "AU-ASD-ISM-ENDPOINT" => "https://github.com/AustralianCyberSecurityCentre/ism-oscal",
  "UK-NCSC-MACOS" => "https://www.ncsc.gov.uk/collection/device-security-guidance/platform-guides/macos",
  "US-NIST-MSCP" => "https://github.com/usnistgov/macos_security",
  "US-DISA-STIG" => "https://github.com/usnistgov/macos_security",
  "CA-CCCS-BASELINE" => "https://www.cyber.gc.ca/en/guidance/baseline-cyber-security-controls-small-and-medium-organizations",
  "NZ-NZISM" => "https://nzism.gcsb.govt.nz/"
}.freeze

POLICY_PERSONAL = "Home / personal use"
POLICY_SMALL_BUSINESS = "Small business"
POLICY_ENTERPRISE = "Enterprise managed"
POLICY_GOVERNMENT = "Government / high assurance"
POLICY_LEVELS = [
  POLICY_PERSONAL,
  POLICY_SMALL_BUSINESS,
  POLICY_ENTERPRISE,
  POLICY_GOVERNMENT
].freeze

PERSONAL_CHECKS = %w[
  filevault
  gatekeeper
  sip
  firewall
  stealth
  software-update
  os-version
  screen-lock
  xprotect
  remote-login
  remote-apple-events
  guest-user
  automatic-login
  password-hints
  file-sharing
  screen-sharing
  ssh-root-login
].freeze

SMALL_BUSINESS_CHECKS = (
  PERSONAL_CHECKS + %w[
    admin-users
    airdrop
    auditd
    edr-presence
    icloud
    mdm
    time-machine
    vpn
  ]
).uniq.freeze

APP_CHECK_REVIEW_ONLY = %w[
  admin-users
  time-machine
  icloud
  vpn
  edr-presence
].freeze

APP_CHECK_MDM = %w[
  mdm
].freeze

CHECK_PATTERNS = [
  [/filevault|full disk|data at rest|data-at-rest|internal apfs|external apfs|encrypted volumes?|encryption on all|encrypt data|enable encryption|encryption and key escrow/i, ["filevault"]],
  [/gatekeeper|notari[sz]|application control|approved software|signed apps?|software restriction|app store|identified developers/i, ["gatekeeper"]],
  [/system integrity protection|\bsip\b|authenticated root|secure boot|startup security|mobile file integrity|library validation|firmware password|recovery lock/i, ["sip"]],
  [/firewall default deny|application firewall|firewall enable|host firewall|inbound connection/i, ["firewall"]],
  [/stealth mode|network discovery|probe/i, ["stealth"]],
  [/software update|macos update|security update|critical update|config data|patch operating systems?|patch applications?|vulnerability management|supported release|latest release|previous release|obsolete products?/i, ["software-update", "os-version"]],
  [/screen saver|screensaver|screen lock|session lock|inactivity|automatic logout|ask for password/i, ["screen-lock"]],
  [/strong user authentication|user authentication|authentication hardening/i, ["screen-lock", "password-hints", "admin-users"]],
  [/secure device configuration|securely configure devices|secure configuration|hardening operating system configurations/i, ["sip", "firewall", "gatekeeper"]],
  [/remote login|ssh disable|ssh service|remote administration|sshd_/i, ["remote-login"]],
  [/remote apple events|\brae\b/i, ["remote-apple-events"]],
  [/guest account|guest login|guest access/i, ["guest-user"]],
  [/automatic login|autologin/i, ["automatic-login"]],
  [/password hints?|retriesuntilhint/i, ["password-hints"]],
  [/auditd|audit flags?|audit files?|audit records?|event log|logging|protective monitoring/i, ["auditd"]],
  [/time machine|backup|restoration|restore-tested|business continuity/i, ["time-machine"]],
  [/airdrop|nearby sharing|ad hoc data transfer/i, ["airdrop"]],
  [/\bmdm\b|mobile device management|automated device enrol|apple business manager|configuration profiles?|declarative device management/i, ["mdm"]],
  [/icloud|apple id|platform syncing|cloud service|managed apple ids?|internet accounts/i, ["icloud"]],
  [/xprotect|malware protection|anti[- ]?virus|endpoint detection|edr|security software/i, ["xprotect", "edr-presence"]],
  [/file sharing|smbd|smb file|network shares?/i, ["file-sharing"]],
  [/screen sharing|screensharing|remote desktop|apple remote desktop|\bard\b/i, ["screen-sharing"]],
  [/permitrootlogin|root login|root account|direct privileged authentication/i, ["ssh-root-login"]],
  [/administrator accounts?|admin accounts?|privileged users?|privileged access|least privilege|authorization control/i, ["admin-users"]],
  [/access control and authorization|access control|authori[sz]ation/i, ["admin-users"]],
  [/secure mobility|mobile access|vpn|always-on|remote network access|ipsec|ikev2|zero trust/i, ["vpn"]],
  [/perimeter defences?|perimeter defenses?|boundary defen[cs]es?/i, ["firewall", "stealth"]]
].freeze

ISM_ENDPOINT_GROUPS = [
  "Guidelines for enterprise mobility",
  "Guidelines for information technology equipment",
  "Guidelines for media",
  "Guidelines for system hardening",
  "Guidelines for system management",
  "Guidelines for security assurance",
  "Guidelines for networking",
  "Guidelines for cryptography",
  "Guidelines for data transfers"
].freeze

NON_HARDENING_SECTION_PATTERNS = [
  /cyber security incidents/i,
  /Guidelines for personnel security/i,
  /Guidelines for enterprise mobility/i,
  /Guidelines for information technology equipment/i,
  /Guidelines for security assurance/i,
  /Guidelines for networking/i,
  /Guidelines for cryptography/i,
  /Guidelines for system hardening > User application hardening/i,
  /Guidelines for system hardening > Virtualisation hardening/i,
  /Guidelines for system hardening > Operating system hardening > (?:PowerShell|Command Shell)/i,
  /Guidelines for system hardening > Operating system hardening > (?:Operating system selection|Standard Operating Environments)/i,
  /Guidelines for system management > System administration/i,
  /(?:management|usage|monitoring|preservation) policy/i,
  /processes? and procedures/i,
  /personnel awareness/i,
  /network documentation/i,
  /maintenance or repairs/i,
  /saniti[sz]ation and destruction/i,
  /media destruction/i,
  /media disposal/i,
  /media saniti[sz]ation/i,
  /Guidelines for media > Media usage > (?:Classifying media|Reclassifying media|Handling media|Labelling media|Removable media register|Sanitising media before first use)/i,
  /classifying it equipment/i,
  /service continuity for online services/i,
  /cryptographic fundamentals/i,
  /transitioning to post-quantum cryptography/i,
  /data transfers/i
].freeze

NON_HARDENING_TEXT_PATTERNS = [
  /out of scope supplemental/i,
  /approved configurations? .* developed, implemented and maintained/i,
  /(?:policy|plan|documentation) is developed, implemented and maintained/i,
  /processes?, and supporting .* procedures, are developed, implemented and maintained/i,
  /procedures are developed, implemented and maintained/i,
  /incident response plan/i,
  /cyber security incidents? (?:are )?reported/i,
  /personnel are advised/i,
  /training|awareness|supplier|procurement|tender documentation/i,
  /risk management|govern, communicate|business impact/i,
  /cloud service providers|online services/i,
  /capacity and availability|denial-of-service/i,
  /doctrine and policy/i,
  /transition plan/i,
  /development and procurement/i,
  /manually importing|manually exporting|manual import|manual export/i,
  /physical(?:ly)? transferred|security briefcase/i,
  /off site|off-site/i,
  /saniti[sz]ation processes|destruction processes|disposal processes/i
].freeze

def not_macos_endpoint?(text, source_section)
  combined = "#{source_section} #{text}".downcase
  non_macos_patterns = [
    /internet explorer|\.net framework|windows defender|microsoft windows|windows powershell|win32|constrained language mode/,
    /powershell/,
    /credential guard|local security authority|memory integrity functionality|attack surface reduction|early launch antimalware|trusted boot|measured boot/,
    /microsoft[’']s recommended application blocklist|microsoft[’']s vulnerable driver blocklist/,
    /active directory|group policy|microsoft ad ds|microsoft ad cs|microsoft ad fs|microsoft entra connect/,
    /domain controllers?|certificate templates?|service principal names?|\bspns?\b|dcsync|sidhistory|sid filtering|forest trusts/,
    /critical servers?|high-value servers?|database servers?|email gateways?|web application firewalls?|cloud-only|cloud posture|baseline security templates/
  ]
  return true if non_macos_patterns.any? { |pattern| combined.match?(pattern) }

  server_scope = combined.match?(/internet-facing servers?|non-internet-facing servers?|server applications?|server application hardening/)
  workstation_scope = combined.match?(/workstations?|macs?|macos|endpoints?/)
  server_scope && !workstation_scope
end

def non_hardening_process?(text, source_section, rule_data)
  return false if rule_data.is_a?(Hash) && !rule_data.empty?

  section = source_section.to_s
  combined = clean("#{source_section} #{text}")
  return true if NON_HARDENING_SECTION_PATTERNS.any? { |pattern| section.match?(pattern) }

  NON_HARDENING_TEXT_PATTERNS.any? { |pattern| combined.match?(pattern) }
end

def require_file!(path, hint)
  return if File.exist?(path)

  warn "Missing #{path}"
  warn hint
  exit 1
end

def app_checks
  source = File.read(File.join(ROOT, "Sources", "MacHardenAudit", "CheckCatalog.swift"))
  source.scan(/AuditDefinition\(\s*id:\s*"([^"]+)",\s*title:\s*"([^"]+)"/m).to_h
end

def clean(text)
  text.to_s.gsub(/\s+/, " ").strip
end

def part_text(parts)
  parts.to_a.flat_map { |part| [part["prose"], part_text(part["parts"])] }.compact.join(" ")
end

def all_controls(group, path = [])
  current_path = path + [group["title"]].compact
  controls = group.fetch("controls", []).map { |control| [control, current_path] }
  group.fetch("groups", []).each do |child|
    controls.concat(all_controls(child, current_path))
  end
  controls
end

def control_statement(control)
  clean(part_text(control["parts"]))
end

def title_from_statement(statement, fallback)
  first_sentence = statement.split(/(?<=[.!?])\s+/).first.to_s
  candidate = first_sentence.empty? ? fallback : first_sentence
  candidate.length > 140 ? "#{candidate[0, 137]}..." : candidate
end

def match_checks(text)
  matches = []
  CHECK_PATTERNS.each do |pattern, check_ids|
    matches.concat(check_ids) if text.match?(pattern)
  end
  matches.uniq
end

def yes_no(value)
  value ? "yes" : "no"
end

def enterprise_only_text?(text)
  text.match?(/mdm|mobile device management|apple business manager|automated device enrol|admin console|edr|endpoint detection|managed apple id|key escrow|activation lock|identity provider|directory services|central(?:ly|ised|ized)|telemetry|documented|approved|formal|organisation|organization|phishing-resistant|multi-factor authentication/i)
end

def policy_levels_for(source_key:, source_id:, title:, source_section:, coverage_status:, check_ids:, text:)
  return [] if coverage_status == "Not applicable"

  combined = clean("#{source_key} #{source_id} #{title} #{source_section} #{text}")
  levels = []
  local_core = (check_ids & PERSONAL_CHECKS).any?
  small_core = (check_ids & SMALL_BUSINESS_CHECKS).any?
  enterprise_only = enterprise_only_text?(combined) || coverage_status == "Requires MDM/admin console"

  if local_core && !enterprise_only
    levels << POLICY_PERSONAL
  end

  if source_key == "CA-CCCS-BASELINE" || (small_core && source_key != "US-DISA-STIG")
    levels << POLICY_SMALL_BUSINESS
  end

  unless source_key == "US-DISA-STIG"
    levels << POLICY_ENTERPRISE
  end

  levels << POLICY_GOVERNMENT
  levels.uniq
end

def classify(check_ids, text, source_section: nil, rule_data: nil)
  section = source_section.to_s.downcase
  return "Not applicable" if ["inherent", "permanent", "not applicable"].include?(section)

  combined = clean(text)
  return "Not applicable" if combined.match?(/out of scope supplemental/i)
  return "Not applicable" if not_macos_endpoint?(combined, source_section)
  return "Not applicable" if non_hardening_process?(combined, source_section, rule_data)

  return "Requires MDM/admin console" if (check_ids & APP_CHECK_MDM).any?
  return "Manual review" if (check_ids & APP_CHECK_REVIEW_ONLY).any?
  return "Automated" unless check_ids.empty?

  has_mobileconfig = rule_data.is_a?(Hash) && rule_data.key?("mobileconfig_info")
  if has_mobileconfig || combined.match?(/mdm|configuration profile|managed setting|declarative device management|admin console/i)
    "Requires MDM/admin console"
  elsif combined.match?(/approved|review|business requirement|restore-tested|central(?:ly|ised|ized)|console|exception/i)
    "Manual review"
  else
    "Planned check"
  end
end

def row(source_key:, jurisdiction:, agency:, source:, source_id:, title:, source_section:, source_count_scope:, text:, app_check_ids: nil, rule_data: nil, notes: nil)
  text = clean(text)
  app_check_ids ||= match_checks("#{source_id} #{title} #{text}")
  coverage_status = classify(app_check_ids, "#{source_id} #{title} #{text}", source_section: source_section, rule_data: rule_data)
  policy_levels = policy_levels_for(
    source_key: source_key,
    source_id: source_id,
    title: title,
    source_section: source_section,
    coverage_status: coverage_status,
    check_ids: app_check_ids,
    text: text
  )
  {
    "jurisdiction" => jurisdiction,
    "agency" => agency,
    "source" => source,
    "source_key" => source_key,
    "source_id" => source_id,
    "title" => clean(title),
    "source_section" => clean(source_section),
    "source_count_scope" => source_count_scope,
    "coverage_status" => coverage_status,
    "policy_levels" => policy_levels.join(";"),
    "policy_home_personal" => yes_no(policy_levels.include?(POLICY_PERSONAL)),
    "policy_small_business" => yes_no(policy_levels.include?(POLICY_SMALL_BUSINESS)),
    "policy_enterprise_managed" => yes_no(policy_levels.include?(POLICY_ENTERPRISE)),
    "policy_government_high_assurance" => yes_no(policy_levels.include?(POLICY_GOVERNMENT)),
    "app_check_ids" => app_check_ids.join(";"),
    "implementation_notes" => clean(notes),
    "source_url" => SOURCE_URLS.fetch(source_key),
    "source_text" => text
  }
end

def load_mscp_rule(rule_id)
  path = Dir[File.join(MSCP_RULES, "**", "#{rule_id}.yaml")].first
  return [{}, nil] unless path

  [YAML.load_file(path), path]
end

def mscp_rows(source_key, baseline_file, jurisdiction, agency, source)
  baseline = YAML.load_file(baseline_file)
  baseline.fetch("profile", []).flat_map do |section|
    section.fetch("rules", []).map do |rule_id|
      rule_data, rule_path = load_mscp_rule(rule_id)
      title = rule_data["title"] || rule_id.tr("_", " ")
      discussion = clean(rule_data["discussion"])
      refs = rule_data.fetch("references", {})
      disa_ids = refs.dig("disa", "disa_stig", "macos_26").to_a.join(";")
      notes = []
      notes << "mSCP rule file: #{rule_path.sub("#{ROOT}/", "")}" if rule_path
      notes << "DISA STIG IDs: #{disa_ids}" unless disa_ids.empty?
      row(
        source_key: source_key,
        jurisdiction: jurisdiction,
        agency: agency,
        source: source,
        source_id: rule_id,
        title: title,
        source_section: section["section"],
        source_count_scope: File.basename(baseline_file),
        text: discussion,
        rule_data: rule_data,
        notes: notes.join(" ")
      )
    end
  end
end

def ism_profile_rows
  catalog = JSON.parse(File.read(File.join(ISM_ROOT, "ISM_E8_ML3-baseline-resolved-profile_catalog.json")))
  catalog.dig("catalog", "groups").flat_map do |group|
    all_controls(group).map do |control, path|
      statement = control_statement(control)
      row(
        source_key: "AU-ASD-E8-ML3",
        jurisdiction: "Australia",
        agency: "ASD/ACSC",
        source: "ASD Essential Eight ML3 OSCAL resolved profile",
        source_id: control["id"],
        title: title_from_statement(statement, control["title"]),
        source_section: path.join(" > "),
        source_count_scope: "ISM_E8_ML3-baseline-resolved-profile_catalog.json",
        text: statement,
        notes: "Essential Eight ML3 control from ASD ISM OSCAL."
      )
    end
  end
end

def ism_endpoint_rows
  catalog = JSON.parse(File.read(File.join(ISM_ROOT, "ISM_catalog.json")))
  catalog.dig("catalog", "groups").flat_map do |group|
    next [] unless ISM_ENDPOINT_GROUPS.include?(group["title"])

    all_controls(group).map do |control, path|
      statement = control_statement(control)
      row(
        source_key: "AU-ASD-ISM-ENDPOINT",
        jurisdiction: "Australia",
        agency: "ASD/ACSC",
        source: "ASD ISM endpoint-applicable candidate controls",
        source_id: control["id"],
        title: title_from_statement(statement, control["title"]),
        source_section: path.join(" > "),
        source_count_scope: "ISM_catalog.json selected endpoint groups",
        text: statement,
        notes: "Candidate Mac endpoint row selected from ISM guideline groups that commonly produce endpoint, MDM, media, network, crypto or audit evidence."
      )
    end
  end.compact
end

def curated_rows
  rows = []

  uk = [
    ["UK-NCSC-MACOS-001", "Automated Device Enrolment and Apple Business Manager", "Prepare your deployment", "Use ADE, Apple Business Manager and MDM so enterprise controls apply before users access company resources."],
    ["UK-NCSC-MACOS-002", "Supported hardware and security-capable Macs", "Prepare your deployment", "Use supported Mac hardware; prefer T2-equipped Intel Macs or Apple Silicon because they provide stronger platform protections."],
    ["UK-NCSC-MACOS-003", "Supported macOS update lifecycle", "Prepare your deployment", "Use Macs that continue to receive macOS software updates and replace vintage or obsolete devices."],
    ["UK-NCSC-MACOS-004", "Encryption and key escrow", "Configure essential security controls", "Enable encryption and escrow recovery or Activation Lock keys to enterprise management."],
    ["UK-NCSC-MACOS-005", "Screen lock within 10 minutes", "Configure essential security controls", "Set the screen to lock after 10 minutes of inactivity."],
    ["UK-NCSC-MACOS-006", "Gatekeeper enforcement", "Configure essential security controls", "Enforce Gatekeeper, preferably hard enforcement for long-term enterprise protection."],
    ["UK-NCSC-MACOS-007", "Automatic OS and application updates", "Configure essential security controls", "Enable automatic software updates for the operating system and applications."],
    ["UK-NCSC-MACOS-008", "Startup security policy", "Configure essential security controls", "Configure startup security policies based on device type."],
    ["UK-NCSC-MACOS-009", "XProtect visibility", "Protect your devices from malware", "Monitor XProtect events through MDM or endpoint telemetry."],
    ["UK-NCSC-MACOS-010", "Endpoint Detection and Response", "Protect your devices from malware", "Use EDR for deeper threat protection and response visibility."],
    ["UK-NCSC-MACOS-011", "VPN and always-on remote access", "Protect your network access", "Use appropriate VPN controls; always-on VPN requires third-party support on macOS."],
    ["UK-NCSC-MACOS-012", "Personal iCloud account restriction", "Protect platform syncing accounts", "Do not allow personal iCloud accounts in enterprise environments unless accepted by policy."],
    ["UK-NCSC-MACOS-013", "Disable iCloud system setting", "Protect platform syncing accounts", "Use MDM restrictions to prevent users signing into iCloud where required."],
    ["UK-NCSC-MACOS-014", "Restrict iCloud sync classes", "Protect platform syncing accounts", "Disable sync classes such as Keychain, Photos and file sync where organisational data controls require it."],
    ["UK-NCSC-MACOS-015", "Managed Apple IDs", "Protect platform syncing accounts", "Use Managed Apple IDs where appropriate, while recognising exclusive use cannot currently be fully enforced across devices."]
  ]
  uk.each do |id, title, section, text|
    rows << row(
      source_key: "UK-NCSC-MACOS",
      jurisdiction: "United Kingdom",
      agency: "NCSC",
      source: "UK NCSC macOS Device Security Guidance v2.1",
      source_id: id,
      title: title,
      source_section: section,
      source_count_scope: "Curated guidance item",
      text: text
    )
  end

  ca = [
    ["CA-BC-3.2", "Patch operating systems and applications", "3.2 Automatically Patch Operating Systems and Applications", "Automatically patch operating systems and applications wherever possible."],
    ["CA-BC-3.3", "Security software", "3.3 Enable Security Software", "Enable and maintain anti-malware or endpoint security software."],
    ["CA-BC-3.4", "Secure device configuration", "3.4 Securely Configure Devices", "Securely configure devices and reduce unnecessary functionality."],
    ["CA-BC-3.5", "Strong user authentication", "3.5 Use Strong User Authentication", "Use strong authentication to protect user and administrative access."],
    ["CA-BC-3.7", "Backup and encrypt data", "3.7 Backup and Encrypt Data", "Back up and encrypt important data."],
    ["CA-BC-3.8", "Secure mobility", "3.8 Secure Mobility", "Secure remote and mobile access to organisational services."],
    ["CA-BC-3.9", "Basic perimeter defences", "3.9 Establish Basic Perimeter Defences", "Use endpoint and network defences to restrict unsolicited access."],
    ["CA-BC-3.12", "Access control and authorization", "3.12 Implement Access Control and Authorization", "Restrict administrative access and remove access when no longer required."],
    ["CA-BC-3.13", "Secure portable media", "3.13 Secure Portable Media", "Limit portable media and require encryption and asset control where used."]
  ]
  ca.each do |id, title, section, text|
    rows << row(
      source_key: "CA-CCCS-BASELINE",
      jurisdiction: "Canada",
      agency: "Canadian Centre for Cyber Security",
      source: "CCCS Baseline Cyber Security Controls",
      source_id: id,
      title: title,
      source_section: section,
      source_count_scope: "Mac endpoint-applicable baseline row",
      text: text
    )
  end

  nz = [
    ["NZISM-TOPIC-AUTH", "Authentication", "Information security topics", "Verify user or process identity before access is granted."],
    ["NZISM-TOPIC-LOGGING", "Logging", "Information security topics", "Collect network and device activity data for security purposes."],
    ["NZISM-TOPIC-VULN", "Vulnerability management", "Information security topics", "Keep systems protected throughout their lifecycle."]
  ]
  nz.each do |id, title, section, text|
    rows << row(
      source_key: "NZ-NZISM",
      jurisdiction: "New Zealand",
      agency: "NCSC/GCSB",
      source: "NZISM macOS-applicable topic mapping",
      source_id: id,
      title: title,
      source_section: section,
      source_count_scope: "Curated NZISM hardening topic row",
      text: text,
      notes: nil
    )
  end

  rows
end

def write_csv(rows)
  headers = rows.first.keys
  CSV.open(MATRIX_CSV, "w", write_headers: true, headers: headers) do |csv|
    rows.each { |r| csv << headers.map { |h| r[h] } }
  end
end

def counts_by(rows, key)
  rows.group_by { |r| r[key] }.transform_values(&:count).sort.to_h
end

def markdown_table(rows)
  lines = ["| Source | Rows | Automated | Manual review | Requires MDM/admin console | Planned check |", "|---|---:|---:|---:|---:|---:|"]
  rows.group_by { |r| r["source"] }.sort.each do |source, source_rows|
    statuses = counts_by(source_rows, "coverage_status")
    lines << "| #{source} | #{source_rows.size} | #{statuses.fetch("Automated", 0)} | #{statuses.fetch("Manual review", 0)} | #{statuses.fetch("Requires MDM/admin console", 0)} | #{statuses.fetch("Planned check", 0)} |"
  end
  lines.join("\n")
end

def policy_table(rows)
  descriptions = {
    POLICY_PERSONAL => "Core local checks that make sense for a personally managed Mac.",
    POLICY_SMALL_BUSINESS => "Personal checks plus practical small-business administration, backup, access and security-tool review.",
    POLICY_ENTERPRISE => "Managed Mac controls that can need MDM, central visibility, management ownership or admin review.",
    POLICY_GOVERNMENT => "All retained Mac endpoint rows, including high-assurance and STIG-style requirements."
  }

  lines = ["| Environment level | Rows | Intended use |", "|---|---:|---|"]
  POLICY_LEVELS.each do |level|
    count = rows.count { |row| row["policy_levels"].split(";").include?(level) }
    lines << "| #{level} | #{count} | #{descriptions.fetch(level)} |"
  end
  lines.join("\n")
end

def write_summary(rows, app_checks, excluded_count)
  File.write(SUMMARY_MD, <<~MARKDOWN)
    # Five Eyes macOS Coverage Matrix

    Generated: #{Time.now.utc.iso8601}

    This matrix is a research and implementation planning aid for Mac Harden Audit. It is intentionally scoped to macOS hardening controls: local Mac settings, local evidence, MDM payloads or Mac-admin console checks. It does not treat organisational, physical, personnel, application-development, cloud-only, Windows-only, server-application-only, network-infrastructure-only or policy/process-only controls as Mac hardening checks unless they produce a concrete Mac-local hardening state.

    The generator excluded #{excluded_count} source rows because they were marked inherent/not-applicable by the source profile or triaged as outside macOS hardening posture.

    ## Current App Surface

    Current implemented checks: #{app_checks.size}

    #{app_checks.map { |id, title| "- `#{id}`: #{title}" }.join("\n")}

    ## Coverage Summary

    #{markdown_table(rows)}

    ## Environment Level Summary

    Rows can map to more than one app environment level because stricter environments inherit many practical endpoint-hardening expectations from simpler environments.

    #{policy_table(rows)}

    ## Source Notes

    - Australia ASD/ACSC: ASD publishes ISM in OSCAL and Essential Eight resolved profiles. The generated matrix includes hardening-relevant rows from the Essential Eight ML3 resolved profile and a broader ISM endpoint-candidate subset. Organisational policy, incident handling, disposal, documentation and process-only rows are excluded.
    - United Kingdom NCSC: UK NCSC publishes a macOS Device Security Guidance page and links configuration packs. The public macOS configuration-pack repository currently states that updated macOS packs are under review, so this matrix uses curated guidance rows from the live macOS guide.
    - United States NIST/DISA: mSCP provides the strongest machine-readable macOS rule source. The matrix includes `all_rules_macos_26.0` and `disa_stig_macos_26.0` from the local mSCP clone.
    - Canada CCCS: the CCCS baseline is not a Mac-only benchmark. Rows are the Mac endpoint-applicable baseline controls.
    - New Zealand NZISM: NZISM is not currently available here as a Mac-only benchmark. Rows use only public NZISM topic pages that map to Mac hardening themes such as authentication, logging and vulnerability management.

    ## Files

    - Matrix CSV: `docs/five-eyes-macos-coverage-matrix.csv`
    - Generator: `Scripts/generate_five_eyes_matrix.rb`

    ## Status Meanings

    - `Automated`: the current app has a local check that can collect evidence for the row.
    - `Manual review`: the row is a technical Mac-hardening item, but a person must confirm local state, recoverability, exception need, or admin-console evidence.
    - `Requires MDM/admin console`: the row usually needs MDM, identity, EDR, VPN or admin-console evidence rather than local-only proof.
    - `Planned check`: the row appears Mac endpoint-relevant, but the app does not yet have an automated check, manual-review workflow or admin-console evidence path mapped for it.
  MARKDOWN
end

def main
  require "time"
  FileUtils.mkdir_p(DOCS_DIR)
  require_file!(File.join(MSCP_BASELINES, "all_rules_macos_26.0.yaml"), "Clone mSCP into work/macos_security first.")
  require_file!(File.join(ISM_ROOT, "ISM_catalog.json"), "Clone ASD ISM OSCAL into work/ism-oscal first.")

  checks = app_checks
  rows = []
  rows.concat(ism_profile_rows)
  rows.concat(ism_endpoint_rows)
  rows.concat(mscp_rows("US-NIST-MSCP", File.join(MSCP_BASELINES, "all_rules_macos_26.0.yaml"), "United States", "NIST", "NIST macOS Security Compliance Project all_rules_macos_26.0"))
  rows.concat(mscp_rows("US-DISA-STIG", File.join(MSCP_BASELINES, "disa_stig_macos_26.0.yaml"), "United States", "DISA", "DISA STIG macOS 26.0 via mSCP"))
  rows.concat(curated_rows)
  source_row_count = rows.size
  rows = rows.reject { |r| r["coverage_status"] == "Not applicable" || r["policy_levels"].empty? }
  excluded_count = source_row_count - rows.size

  write_csv(rows)
  write_summary(rows, checks, excluded_count)

  puts "Wrote #{MATRIX_CSV}"
  puts "Wrote #{SUMMARY_MD}"
  puts "Rows: #{rows.size}"
  puts "Excluded non-macOS/not-applicable rows: #{excluded_count}"
  counts_by(rows, "source").each { |source, count| puts "#{count}\t#{source}" }
  counts_by(rows, "coverage_status").each { |status, count| puts "#{count}\t#{status}" }
  POLICY_LEVELS.each { |level| puts "#{rows.count { |row| row["policy_levels"].split(";").include?(level) }}\t#{level}" }
end

main if $PROGRAM_NAME == __FILE__
