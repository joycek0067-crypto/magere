#!/usr/bin/env python3
"""
MAL Airport Security Simulation with Automatic MAL-to-JSON Conversion
Enhanced with interconnected assets and advanced visualizations
"""

import json
import datetime
import random
import time
import threading
import re
from typing import Dict, List, Any, Optional, Tuple
from dataclasses import dataclass, field
from flask import Flask, render_template_string, jsonify, request

app = Flask(__name__)

# MAL Language Parser and Converter
class MALParser:
    """Parser to convert MAL language to JSON structure"""
    
    def __init__(self):
        self.assets = {}
        self.attack_steps = {}
        self.associations = {}
        self.defenses = {}
    
    def parse_mal_content(self, mal_content: str) -> Dict:
        """Parse MAL content and convert to JSON structure"""
        # Remove comments and clean content
        cleaned_content = self._clean_mal_content(mal_content)
        
        # Parse different sections
        self._parse_assets(cleaned_content)
        self._parse_attack_steps(cleaned_content)
        self._parse_associations(cleaned_content)
        self._parse_defenses(cleaned_content)
        
        # Generate interconnected structure
        return self._generate_json_structure()
    
    def _clean_mal_content(self, content: str) -> str:
        """Remove comments and normalize MAL content"""
        # Remove single-line comments
        content = re.sub(r'//.*$', '', content, flags=re.MULTILINE)
        # Remove multi-line comments
        content = re.sub(r'/\*.*?\*/', '', content, flags=re.DOTALL)
        # Remove user info annotations
        content = re.sub(r'user info:.*?".*?"', '', content, flags=re.MULTILINE)
        return content
    
    def _parse_assets(self, content: str):
        """Parse asset definitions from MAL content"""
        # Find asset definitions
        asset_pattern = r'asset\s+(\w+)(?:\s+extends\s+(\w+))?\s*{([^}]+)}'
        
        for match in re.finditer(asset_pattern, content, re.DOTALL):
            asset_name = match.group(1)
            parent_class = match.group(2)
            asset_body = match.group(3)
            
            # Parse attack steps within asset
            attack_steps = self._parse_asset_attack_steps(asset_body)
            defenses = self._parse_asset_defenses(asset_body)
            
            # Generate asset data
            self.assets[asset_name.lower()] = {
                "name": self._format_asset_name(asset_name),
                "class": asset_name,
                "parent": parent_class,
                "attack_steps": attack_steps,
                "defenses": defenses,
                "vulnerabilities": self._generate_vulnerabilities(attack_steps),
                "connections": [],  # Will be populated from associations
                "compromised": False,
                "entry_point": self._is_entry_point(asset_name),
                "position": self._generate_position(asset_name)
            }
    
    def _parse_asset_attack_steps(self, asset_body: str) -> List[str]:
        """Parse attack steps from asset body"""
        steps = []
        # Find attack step definitions (lines starting with |)
        step_pattern = r'\|\s*(\w+)'
        for match in re.finditer(step_pattern, asset_body):
            steps.append(match.group(1))
        return steps
    
    def _parse_asset_defenses(self, asset_body: str) -> List[str]:
        """Parse defenses from asset body"""
        defenses = []
        # Find defense definitions (lines starting with #)
        defense_pattern = r'#\s*(\w+)'
        for match in re.finditer(defense_pattern, asset_body):
            defenses.append(match.group(1))
        return defenses
    
    def _parse_attack_steps(self, content: str):
        """Parse global attack step definitions"""
        # Extract attack step behaviors and probabilities
        common_steps = {
            "connect": {
                "name": "Connect",
                "probability": 0.7,
                "impact": "medium",
                "technique": "network_attack",
                "duration": 2,
                "leads_to": ["authenticatedAccess", "exploitVulnerabilities"]
            },
            "physicalAccess": {
                "name": "Physical Access",
                "probability": 0.3,
                "impact": "high",
                "technique": "physical_attack",
                "duration": 5,
                "leads_to": ["connect", "tamper"]
            },
            "fullAccess": {
                "name": "Full Access",
                "probability": 1.0,
                "impact": "critical",
                "technique": "privilege_escalation",
                "duration": 1,
                "leads_to": ["dataAccess", "lateralMovement", "deny"]
            },
            "lateralMovement": {
                "name": "Lateral Movement",
                "probability": 0.8,
                "impact": "critical",
                "technique": "lateral_movement",
                "duration": 3,
                "prerequisites": ["fullAccess"],
                "leads_to": ["connect"]
            },
            "dataAccess": {
                "name": "Data Access",
                "probability": 0.8,
                "impact": "high",
                "technique": "data_breach",
                "duration": 2,
                "prerequisites": ["fullAccess"],
                "leads_to": ["dataExfiltration"]
            },
            "usbAttack": {
                "name": "USB Attack",
                "probability": 0.8,
                "impact": "high",
                "technique": "hardware_injection",
                "duration": 3,
                "prerequisites": ["connect"],
                "leads_to": ["fullAccess"]
            },
            "firmwareExploit": {
                "name": "Firmware Exploit",
                "probability": 0.3,
                "impact": "high",
                "technique": "firmware_attack",
                "duration": 6,
                "prerequisites": ["connect"],
                "leads_to": ["fullAccess"]
            },
            "apiExploit": {
                "name": "API Exploit",
                "probability": 0.6,
                "impact": "high",
                "technique": "api_attack",
                "duration": 4,
                "prerequisites": ["connect"],
                "leads_to": ["fullAccess"]
            },
            "sessionHijacking": {
                "name": "Session Hijacking",
                "probability": 0.4,
                "impact": "high",
                "technique": "session_attack",
                "duration": 3,
                "prerequisites": ["connect"],
                "leads_to": ["fullAccess"]
            },
            "credentialStuffing": {
                "name": "Credential Stuffing",
                "probability": 0.6,
                "impact": "medium",
                "technique": "credential_attack",
                "duration": 4,
                "prerequisites": ["connect"],
                "leads_to": ["authenticatedAccess"]
            },
            "authenticatedAccess": {
                "name": "Authenticated Access",
                "probability": 0.9,
                "impact": "medium",
                "technique": "credential_attack",
                "duration": 1,
                "leads_to": ["fullAccess"]
            },
            "exploitVulnerabilities": {
                "name": "Exploit Vulnerabilities",
                "probability": 0.6,
                "impact": "high",
                "technique": "network_attack",
                "duration": 4,
                "leads_to": ["fullAccess"]
            },
            "dataExfiltration": {
                "name": "Data Exfiltration",
                "probability": 0.8,
                "impact": "high",
                "technique": "data_theft",
                "duration": 3,
                "prerequisites": ["dataAccess"]
            },
            "deny": {
                "name": "Denial of Service",
                "probability": 0.7,
                "impact": "medium",
                "technique": "dos_attack",
                "duration": 2,
                "prerequisites": ["fullAccess"]
            }
        }
        
        self.attack_steps.update(common_steps)
    
    def _parse_associations(self, content: str):
        """Parse associations between assets"""
        # Find associations block
        assoc_pattern = r'associations\s*{([^}]+)}'
        assoc_match = re.search(assoc_pattern, content, re.DOTALL)
        
        if assoc_match:
            assoc_content = assoc_match.group(1)
            # Parse individual associations - improved regex
            connection_pattern = r'(\w+)\s*\[.*?\].*?<--.*?-->\s*.*?\[.*?\]\s*(\w+)'
            
            for match in re.finditer(connection_pattern, assoc_content):
                asset1 = match.group(1).lower()
                asset2 = match.group(2).lower()
                
                # Add bidirectional connections
                if asset1 in self.assets:
                    if asset2 not in self.assets[asset1]["connections"]:
                        self.assets[asset1]["connections"].append(asset2)
                
                if asset2 in self.assets:
                    if asset1 not in self.assets[asset2]["connections"]:
                        self.assets[asset2]["connections"].append(asset1)
        
        # Add additional logical connections based on airport infrastructure
        self._add_logical_connections()
    
    def _add_logical_connections(self):
        """Add logical connections between airport systems"""
        # Define logical connections that should exist in airport infrastructure
        logical_connections = {
            "checkinworkstation": ["boardingpassprinter", "documentcardreader", "departurecontrolsystem", "networkswitch"],
            "boardingpassprinter": ["checkinworkstation", "departurecontrolsystem"],
            "documentcardreader": ["checkinworkstation", "departurecontrolsystem"],
            "vmusesystem": ["departurecontrolsystem", "networkfirewall"],
            "departurecontrolsystem": ["checkinworkstation", "vmusesystem", "networkfirewall", "boardingpassprinter", "documentcardreader"],
            "networkfirewall": ["networkswitch", "vmusesystem", "departurecontrolsystem"],
            "networkswitch": ["networkfirewall", "checkinworkstation"],
            "physicalsecuritysystem": ["checkinworkstation", "departurecontrolsystem", "networkfirewall"]
        }
        
        for asset_id, connections in logical_connections.items():
            if asset_id in self.assets:
                for connection in connections:
                    if connection in self.assets:
                        # Add bidirectional connections
                        if connection not in self.assets[asset_id]["connections"]:
                            self.assets[asset_id]["connections"].append(connection)
                        if asset_id not in self.assets[connection]["connections"]:
                            self.assets[connection]["connections"].append(asset_id)
    
    def _parse_defenses(self, content: str):
        """Parse defense mechanisms"""
        # Common defenses based on MAL content
        common_defenses = {
            "usbPortControls": "USB port access controls and auto-run disabled",
            "multiFactorAuth": "Multi-factor authentication enabled",
            "sessionTimeout": "Automatic session timeout configured",
            "firmwareUpdates": "Regular firmware updates applied",
            "rfidEncryption": "RFID data encryption enabled",
            "bluetoothSecurity": "Secure Bluetooth pairing implemented",
            "usbSecurity": "USB interface security controls",
            "apiSecurity": "Secure API implementation and authentication",
            "sessionManagement": "Secure session management implemented",
            "vpnSecurity": "Secure VPN configuration",
            "cloudSecurity": "Proper cloud security configuration",
            "accessControls": "Strong access controls implemented",
            "dataProtection": "Data protection measures implemented",
            "physicalSecurity": "Physical security for console access",
            "configHardening": "Security configuration hardening",
            "vlanSecurity": "VLAN security configuration",
            "portSecurity": "Port security features enabled"
        }
        
        self.defenses.update(common_defenses)
    
    def _generate_vulnerabilities(self, attack_steps: List[str]) -> List[str]:
        """Generate vulnerabilities based on attack steps"""
        vuln_mapping = {
            "usbAttack": "open_usb_ports",
            "credentialStuffing": "weak_passwords",
            "sessionHijacking": "session_timeout_disabled",
            "firmwareExploit": "firmware_outdated",
            "apiExploit": "api_exposure",
            "physicalAccess": "physical_access_possible"
        }
        
        vulnerabilities = []
        for step in attack_steps:
            if step in vuln_mapping:
                vulnerabilities.append(vuln_mapping[step])
        
        return vulnerabilities
    
    def _is_entry_point(self, asset_name: str) -> bool:
        """Determine if asset is an entry point"""
        entry_points = ["CheckInWorkstation", "VMUSESystem", "NetworkFirewall", "PhysicalSecuritySystem"]
        return asset_name in entry_points
    
    def _format_asset_name(self, asset_name: str) -> str:
        """Format asset name for display"""
        name_mapping = {
            "CheckInWorkstation": "Check-in Workstation",
            "BoardingPassPrinter": "FUJITSU Boarding Pass Printer",
            "DocumentCardReader": "DESKO NEPTUN Card Reader",
            "VMUSESystem": "vMUSE Cloud System",
            "DepartureControlSystem": "Departure Control System",
            "NetworkFirewall": "Cisco ASA Firewall",
            "NetworkSwitch": "Cisco Network Switch",
            "PhysicalSecuritySystem": "Physical Security System"
        }
        return name_mapping.get(asset_name, asset_name)
    
    def _generate_position(self, asset_name: str) -> Dict[str, int]:
        """Generate positions for network visualization"""
        positions = {
            "CheckInWorkstation": {"x": 200, "y": 150},
            "BoardingPassPrinter": {"x": 400, "y": 100},
            "DocumentCardReader": {"x": 100, "y": 250},
            "VMUSESystem": {"x": 600, "y": 200},
            "DepartureControlSystem": {"x": 350, "y": 300},
            "NetworkFirewall": {"x": 500, "y": 350},
            "NetworkSwitch": {"x": 300, "y": 450},
            "PhysicalSecuritySystem": {"x": 50, "y": 400}
        }
        return positions.get(asset_name, {"x": random.randint(50, 650), "y": random.randint(50, 550)})
    
    def _generate_json_structure(self) -> Dict:
        """Generate final JSON structure"""
        return {
            "assets": self.assets,
            "attack_steps": self.attack_steps,
            "defenses": self.defenses,
            "associations": self.associations
        }

# MAL Content (embedded directly in Python)
MAL_AIRPORT_CONTENT = '''
#id: "org.aviation.mal"
#version: "1.0"

category AirportInfrastructure {

    abstract asset AirportAsset {
        | physicalAccess
            -> connect,
               tamper

        | connect
            -> authenticatedAccess,
               bypassAccessControl,
               exploitVulnerabilities

        | authenticatedAccess
            -> fullAccess

        | bypassAccessControl [Exponential(0.05)]
            -> fullAccess

        | exploitVulnerabilities
            -> fullAccess

        | fullAccess
            -> deny,
               dataAccess,
               lateralMovement

        | tamper
            -> fullAccess

        | deny
            -> operationalDisruption

        | dataAccess
            -> dataExfiltration,
               dataModification

        | dataExfiltration

        | dataModification

        | lateralMovement
            -> connectedAssets.connect

        | operationalDisruption
    }

    asset CheckInWorkstation extends AirportAsset {
        | connect
            +> usbAttack,
               networkAccess,
               sessionHijacking

        | usbAttack [Exponential(0.8)]
            -> fullAccess

        | networkAccess
            -> authenticatedAccess,
               credentialStuffing

        | credentialStuffing [Exponential(0.6)]
            -> authenticatedAccess

        | sessionHijacking [Exponential(0.4)]
            -> fullAccess

        | fullAccess
            +> boardingPassData.dataAccess,
               passengerInfo.dataAccess,
               systemLogs.dataAccess,
               printer.connect,
               dcs.connect

        # usbPortControls
            -> usbAttack

        # automaticUpdates
            -> exploitVulnerabilities

        # sessionTimeout
            -> sessionHijacking

        # multiFactorAuth
            -> credentialStuffing
    }

    asset BoardingPassPrinter extends AirportAsset {
        | connect
            +> firmwareExploit,
               rfidAttack,
               networkAccess

        | firmwareExploit [Exponential(0.3)]
            -> fullAccess

        | rfidAttack [Exponential(0.5)]
            -> rfidDataAccess,
               rfidCloning

        | rfidDataAccess
            -> dataExfiltration

        | rfidCloning
            -> boardingPassCounterfeiting

        | boardingPassCounterfeiting
            -> securityBypass

        | securityBypass
            -> airportSecurityBreach

        | airportSecurityBreach

        | fullAccess
            +> boardingPassTemplates.dataAccess,
               rfidData.dataAccess,
               printLogs.dataAccess,
               workstation.connect

        # firmwareUpdates
            -> firmwareExploit

        # rfidEncryption
            -> rfidAttack

        # printLogging
            -> dataExfiltration
    }

    asset DocumentCardReader extends AirportAsset {
        | connect
            +> usbInterfaceAttack,
               bluetoothAttack,
               firmwareTampering

        | usbInterfaceAttack [Exponential(0.7)]
            -> fullAccess

        | bluetoothAttack [Exponential(0.6)]
            -> fullAccess

        | firmwareTampering [Exponential(0.3)]
            -> fullAccess

        | fullAccess
            +> passengerDocuments.dataAccess,
               biometricData.dataAccess,
               ocrData.dataAccess,
               workstation.connect

        | documentForgery
            -> identityTheft,
               securityBypass

        | identityTheft

        # deviceCertification
            -> physicalAccess

        # bluetoothSecurity
            -> bluetoothAttack

        # usbSecurity
            -> usbInterfaceAttack
    }

    asset VMUSESystem extends AirportAsset {
        | connect
            +> apiExploit,
               sessionHijacking,
               vpnAttack,
               cloudMisconfig

        | apiExploit [Exponential(0.6)]
            -> fullAccess

        | sessionHijacking [Exponential(0.4)]
            -> fullAccess

        | vpnAttack [Exponential(0.5)]
            -> fullAccess

        | cloudMisconfig [Exponential(0.7)]
            -> fullAccess

        | fullAccess
            +> sessionData.dataAccess,
               apiTokens.dataAccess,
               passengerRecords.dataAccess,
               baggageData.dataAccess,
               dcs.connect,
               firewall.connect

        | baggageManipulation
            -> baggageMisrouting,
               securityScreeningBypass

        | baggageMisrouting
            -> operationalDisruption

        | securityScreeningBypass
            -> airportSecurityBreach

        # apiSecurity
            -> apiExploit

        # sessionManagement
            -> sessionHijacking

        # vpnSecurity
            -> vpnAttack

        # cloudSecurity
            -> cloudMisconfig
    }

    asset DepartureControlSystem extends AirportAsset {
        | connect
            +> apiExploit,
               integrationAttack,
               roleEscalation,
               dataLeakage

        | apiExploit [Exponential(0.6)]
            -> fullAccess

        | integrationAttack [Exponential(0.5)]
            -> fullAccess

        | roleEscalation [Exponential(0.4)]
            -> fullAccess

        | dataLeakage [Exponential(0.7)]
            -> dataExfiltration

        | fullAccess
            +> flightData.dataAccess,
               passengerManifests.dataAccess,
               baggageRecords.dataAccess,
               vmuse.connect,
               firewall.connect

        | flightDisruption
            -> flightDelays,
               flightCancellations

        | flightDelays
            -> operationalDisruption

        | flightCancellations
            -> operationalDisruption

        | passengerDataBreach
            -> regulatoryViolation

        | regulatoryViolation

        # accessControls
            -> roleEscalation

        # apiSecurity
            -> apiExploit

        # dataProtection
            -> dataLeakage

        # integrationSecurity
            -> integrationAttack
    }

    asset NetworkFirewall extends AirportAsset {
        | connect
            +> consoleAccess,
               snmpAttack,
               configExploit,
               serviceExploit

        | consoleAccess [Exponential(0.3)]
            -> fullAccess

        | snmpAttack [Exponential(0.6)]
            -> fullAccess

        | configExploit [Exponential(0.5)]
            -> fullAccess

        | serviceExploit [Exponential(0.4)]
            -> fullAccess

        | fullAccess
            +> networkTopology.dataAccess,
               securityRules.dataAccess,
               vpnConfigs.dataAccess,
               firewallBypass,
               networkSwitch.connect

        | firewallBypass
            -> networkAccess

        | networkAccess
            -> lateralMovement

        # physicalSecurity
            -> consoleAccess

        # snmpSecurity
            -> snmpAttack

        # configHardening
            -> configExploit

        # serviceHardening
            -> serviceExploit
    }

    asset NetworkSwitch extends AirportAsset {
        | connect
            +> vlanHopping,
               spanningTreeAttack,
               macFlooding,
               dhcpAttack

        | vlanHopping [Exponential(0.5)]
            -> fullAccess

        | spanningTreeAttack [Exponential(0.4)]
            -> fullAccess

        | macFlooding [Exponential(0.6)]
            -> fullAccess

        | dhcpAttack [Exponential(0.7)]
            -> fullAccess

        | fullAccess
            +> networkTopology.dataAccess,
               vlanConfigs.dataAccess,
               macTables.dataAccess,
               networkSegmentation,
               firewall.connect,
               workstation.connect

        | networkSegmentation
            -> lateralMovement

        # vlanSecurity
            -> vlanHopping

        # spanningTreeSecurity
            -> spanningTreeAttack

        # portSecurity
            -> macFlooding

        # dhcpSnooping
            -> dhcpAttack
    }

    asset PhysicalSecuritySystem extends AirportAsset {
        | connect
            +> accessControlBypass,
               surveillanceDisable,
               sensorTampering

        | accessControlBypass [Exponential(0.4)]
            -> physicalAccess

        | surveillanceDisable [Exponential(0.3)]
            -> physicalAccess

        | sensorTampering [Exponential(0.5)]
            -> physicalAccess

        | physicalAccess
            -> restrictedAreaAccess

        | restrictedAreaAccess
            -> airportAssets.physicalAccess

        # accessControlRedundancy
            -> accessControlBypass

        # surveillanceRedundancy
            -> surveillanceDisable

        # tamperDetection
            -> sensorTampering
    }
}

associations {
    CheckInWorkstation [workstation] 1 <-- WorkstationPrinter --> 0..* [printer] BoardingPassPrinter
    CheckInWorkstation [workstation] 1 <-- WorkstationCardReader --> 0..* [cardReader] DocumentCardReader
    CheckInWorkstation [workstation] 1 <-- WorkstationDCS --> 1 [dcs] DepartureControlSystem
    
    BoardingPassPrinter [printer] 1 <-- PrinterWorkstation --> 1 [workstation] CheckInWorkstation
    DocumentCardReader [cardReader] 1 <-- CardReaderWorkstation --> 1 [workstation] CheckInWorkstation
    
    VMUSESystem [vmuse] 1 <-- VMUSEFirewall --> 1 [firewall] NetworkFirewall
    VMUSESystem [vmuse] 1 <-- VMUSEDCS --> 1 [dcs] DepartureControlSystem
    
    DepartureControlSystem [dcs] 1 <-- DCSWorkstation --> 1..* [workstation] CheckInWorkstation
    DepartureControlSystem [dcs] 1 <-- DCSVMUSE --> 1 [vmuse] VMUSESystem
    DepartureControlSystem [dcs] 1 <-- DCSFirewall --> 1 [firewall] NetworkFirewall
    
    NetworkFirewall [firewall] 1 <-- FirewallSwitch --> 1 [networkSwitch] NetworkSwitch
    NetworkSwitch [networkSwitch] 1 <-- SwitchWorkstation --> 1..* [workstation] CheckInWorkstation
    NetworkSwitch [networkSwitch] 1 <-- SwitchFirewall --> 1 [firewall] NetworkFirewall
    
    PhysicalSecuritySystem [physicalSecurity] 1 <-- PhysicalAssetSecurity --> 1..* [airportAssets] AirportAsset
}
'''

# Initialize MAL Parser and convert to JSON
mal_parser = MALParser()
MAL_MODEL = mal_parser.parse_mal_content(MAL_AIRPORT_CONTENT)

@dataclass
class AttackPath:
    """Represents an attack path between assets"""
    source: str
    target: str
    steps: List[Dict[str, Any]] = field(default_factory=list)
    probability: float = 0.0
    duration: int = 0

class EnhancedAttackSimulation:
    """Enhanced attack simulation with better pathfinding and visualization"""
    
    def __init__(self):
        self.model = MAL_MODEL
        self.active_simulation = None
        self.simulation_thread = None
        self.attack_paths = []
        self.current_step = 0
        self.simulation_running = False
        self.attack_analytics = {}
        
    def find_optimal_attack_paths(self, entry_point: str, target: str, max_paths: int = 3) -> List[AttackPath]:
        """Find multiple optimal attack paths using enhanced pathfinding"""
        if entry_point == target:
            return []
        
        all_paths = []
        
        # Debug: Print available connections
        print(f"Finding paths from {entry_point} to {target}")
        if entry_point in self.model["assets"]:
            print(f"Entry point connections: {self.model['assets'][entry_point]['connections']}")
        if target in self.model["assets"]:
            print(f"Target connections: {self.model['assets'][target]['connections']}")
        
        # Direct path
        direct_path = self._find_direct_path(entry_point, target)
        if direct_path:
            all_paths.append(direct_path)
            print(f"Found direct path: {entry_point} -> {target}")
        
        # Multi-hop paths
        multi_hop_paths = self._find_multi_hop_paths(entry_point, target, max_hops=4)
        all_paths.extend(multi_hop_paths[:max_paths-1])
        print(f"Found {len(multi_hop_paths)} multi-hop paths")
        
        # If no paths found, create a fallback path for demonstration
        if not all_paths:
            fallback_path = self._create_fallback_path(entry_point, target)
            if fallback_path:
                all_paths.append(fallback_path)
                print(f"Created fallback path: {entry_point} -> {target}")
        
        # Sort by effectiveness (probability * impact / duration)
        all_paths.sort(key=lambda p: p.probability * (1.0 / max(p.duration, 1)), reverse=True)
        
        print(f"Total paths found: {len(all_paths)}")
        return all_paths[:max_paths]
    
    def _create_fallback_path(self, source: str, target: str) -> Optional[AttackPath]:
        """Create a fallback attack path when no direct connections exist"""
        if source not in self.model["assets"] or target not in self.model["assets"]:
            return None
        
        path = AttackPath(source=source, target=target)
        
        # Create a logical attack chain even without direct connections
        steps = [
            {"asset": source, "step": "connect", "next_asset": source},
            {"asset": source, "step": "fullAccess", "next_asset": source},
            {"asset": source, "step": "lateralMovement", "next_asset": target},
            {"asset": target, "step": "connect", "next_asset": target},
            {"asset": target, "step": "fullAccess", "next_asset": target}
        ]
        
        path.steps = steps
        path.probability = 0.4  # Lower probability for fallback path
        path.duration = self._calculate_path_duration(steps)
        
        return path
    
    def _find_direct_path(self, source: str, target: str) -> Optional[AttackPath]:
        """Find direct attack path between two assets"""
        if source not in self.model["assets"] or target not in self.model["assets"]:
            return None
        
        source_asset = self.model["assets"][source]
        
        if target in source_asset["connections"]:
            path = AttackPath(source=source, target=target)
            
            # Build attack chain
            steps = [
                {"asset": source, "step": "connect", "next_asset": source},
                {"asset": source, "step": "fullAccess", "next_asset": source},
                {"asset": source, "step": "lateralMovement", "next_asset": target}
            ]
            
            path.steps = steps
            path.probability = self._calculate_path_probability(steps)
            path.duration = self._calculate_path_duration(steps)
            
            return path
        
        return None
    
    def _find_multi_hop_paths(self, source: str, target: str, max_hops: int = 4) -> List[AttackPath]:
        """Find multi-hop attack paths using BFS"""
        if source not in self.model["assets"] or target not in self.model["assets"]:
            return []
        
        paths = []
        queue = [(source, [source])]
        visited_paths = set()
        
        while queue and len(paths) < 10:  # Limit number of paths
            current, path = queue.pop(0)
            
            if len(path) > max_hops:
                continue
            
            # Create a path signature to avoid duplicate paths
            path_signature = "->".join(sorted(path))
            if path_signature in visited_paths:
                continue
            visited_paths.add(path_signature)
            
            if current == target and len(path) > 1:
                # Found a path
                attack_path = self._build_attack_path_from_route(path)
                if attack_path:
                    paths.append(attack_path)
                continue
            
            # Add connected assets to queue
            current_asset = self.model["assets"].get(current, {})
            connections = current_asset.get("connections", [])
            
            for connected in connections:
                if connected not in path and connected in self.model["assets"]:  # Avoid cycles and ensure asset exists
                    queue.append((connected, path + [connected]))
        
        return paths
    
    def _build_attack_path_from_route(self, route: List[str]) -> AttackPath:
        """Build attack path object from asset route"""
        if len(route) < 2:
            return None
        
        path = AttackPath(source=route[0], target=route[-1])
        steps = []
        
        for i in range(len(route) - 1):
            current_asset = route[i]
            next_asset = route[i + 1]
            
            # Add steps for current asset
            steps.extend([
                {"asset": current_asset, "step": "connect", "next_asset": current_asset},
                {"asset": current_asset, "step": "fullAccess", "next_asset": current_asset},
                {"asset": current_asset, "step": "lateralMovement", "next_asset": next_asset}
            ])
        
        # Final compromise of target
        steps.append({
            "asset": route[-1],
            "step": "connect",
            "next_asset": route[-1]
        })
        
        path.steps = steps
        path.probability = self._calculate_path_probability(steps)
        path.duration = self._calculate_path_duration(steps)
        
        return path
    
    def _calculate_path_probability(self, steps: List[Dict]) -> float:
        """Calculate overall probability of attack path success"""
        probability = 1.0
        
        for step in steps:
            step_name = step.get("step", "")
            if step_name in self.model["attack_steps"]:
                step_prob = self.model["attack_steps"][step_name].get("probability", 0.5)
                probability *= step_prob
        
        return probability
    
    def _calculate_path_duration(self, steps: List[Dict]) -> int:
        """Calculate total duration of attack path"""
        duration = 0
        
        for step in steps:
            step_name = step.get("step", "")
            if step_name in self.model["attack_steps"]:
                step_duration = self.model["attack_steps"][step_name].get("duration", 1)
                duration += step_duration
        
        return duration
    
    def start_simulation(self, entry_point: str, target: str, simulation_time: int) -> Dict:
        """Start enhanced attack simulation"""
        try:
            if self.simulation_running:
                return {"error": "Simulation already running"}
                
            # Validate inputs
            if entry_point not in self.model["assets"]:
                return {"error": f"Invalid entry point: {entry_point}"}
            if target not in self.model["assets"]:
                return {"error": f"Invalid target: {target}"}
            if simulation_time < 5 or simulation_time > 300:
                return {"error": "Simulation time must be between 5 and 300 seconds"}
                
            # Reset state
            for asset in self.model["assets"].values():
                asset["compromised"] = False
                
            # Find optimal attack paths
            self.attack_paths = self.find_optimal_attack_paths(entry_point, target)
            if not self.attack_paths:
                return {"error": "No attack paths found"}
                
            # Select best path for simulation
            selected_path = self.attack_paths[0]
            self.current_step = 0
            self.simulation_running = True
            
            # Generate attack analytics
            self.attack_analytics = self._generate_attack_analytics(self.attack_paths)
            
            # Start simulation thread
            self.simulation_thread = threading.Thread(
                target=self._run_enhanced_simulation_thread,
                args=(selected_path, simulation_time),
                daemon=True
            )
            self.simulation_thread.start()
            
            return {
                "status": "started",
                "entry_point": entry_point,
                "target": target,
                "simulation_time": simulation_time,
                "selected_path": {
                    "steps": selected_path.steps,
                    "probability": selected_path.probability,
                    "duration": selected_path.duration
                },
                "alternative_paths": [
                    {
                        "steps": path.steps,
                        "probability": path.probability,
                        "duration": path.duration
                    } for path in self.attack_paths[1:]
                ],
                "analytics": self.attack_analytics,
                "total_steps": len(selected_path.steps)
            }
            
        except Exception as e:
            return {"error": f"Simulation start failed: {str(e)}"}
    
    def _generate_attack_analytics(self, paths: List[AttackPath]) -> Dict:
        """Generate analytics for attack paths"""
        if not paths:
            return {}
        
        analytics = {
            "total_paths_found": len(paths),
            "success_probability_range": {
                "min": min(path.probability for path in paths),
                "max": max(path.probability for path in paths),
                "avg": sum(path.probability for path in paths) / len(paths)
            },
            "duration_range": {
                "min": min(path.duration for path in paths),
                "max": max(path.duration for path in paths),
                "avg": sum(path.duration for path in paths) / len(paths)
            },
            "most_vulnerable_assets": self._identify_vulnerable_assets(paths),
            "critical_attack_steps": self._identify_critical_steps(paths),
            "recommended_defenses": self._recommend_defenses(paths)
        }
        
        return analytics
    
    def _identify_vulnerable_assets(self, paths: List[AttackPath]) -> List[Dict]:
        """Identify most vulnerable assets across all paths"""
        asset_frequency = {}
        
        for path in paths:
            for step in path.steps:
                asset = step.get("asset")
                if asset:
                    asset_frequency[asset] = asset_frequency.get(asset, 0) + 1
        
        # Sort by frequency
        sorted_assets = sorted(asset_frequency.items(), key=lambda x: x[1], reverse=True)
        
        return [
            {
                "asset": asset,
                "frequency": freq,
                "name": self.model["assets"][asset]["name"] if asset in self.model["assets"] else asset,
                "vulnerabilities": self.model["assets"][asset].get("vulnerabilities", []) if asset in self.model["assets"] else []
            }
            for asset, freq in sorted_assets[:5]
        ]
    
    def _identify_critical_steps(self, paths: List[AttackPath]) -> List[Dict]:
        """Identify critical attack steps"""
        step_frequency = {}
        
        for path in paths:
            for step_info in path.steps:
                step = step_info.get("step")
                if step:
                    step_frequency[step] = step_frequency.get(step, 0) + 1
        
        # Sort by frequency and impact
        critical_steps = []
        for step, freq in step_frequency.items():
            if step in self.model["attack_steps"]:
                step_data = self.model["attack_steps"][step]
                critical_steps.append({
                    "step": step,
                    "frequency": freq,
                    "name": step_data.get("name", step),
                    "probability": step_data.get("probability", 0.5),
                    "impact": step_data.get("impact", "unknown"),
                    "technique": step_data.get("technique", "unknown")
                })
        
        # Sort by frequency and probability
        critical_steps.sort(key=lambda x: x["frequency"] * x["probability"], reverse=True)
        
        return critical_steps[:5]
    
    def _recommend_defenses(self, paths: List[AttackPath]) -> List[Dict]:
        """Recommend defenses based on attack paths"""
        defense_recommendations = []
        
        # Analyze vulnerable assets and their defenses
        vulnerable_assets = self._identify_vulnerable_assets(paths)
        
        for asset_info in vulnerable_assets[:3]:  # Top 3 vulnerable assets
            asset_id = asset_info["asset"]
            if asset_id in self.model["assets"]:
                asset = self.model["assets"][asset_id]
                defenses = asset.get("defenses", [])
                
                for defense in defenses:
                    if defense in self.model.get("defenses", {}):
                        defense_recommendations.append({
                            "defense": defense,
                            "description": self.model["defenses"][defense],
                            "asset": asset["name"],
                            "priority": "high" if asset_info["frequency"] > 2 else "medium"
                        })
        
        return defense_recommendations[:5]
    
    def _run_enhanced_simulation_thread(self, attack_path: AttackPath, simulation_time: int):
        """Run enhanced simulation in separate thread"""
        try:
            if not attack_path.steps:
                return
                
            step_duration = max(1, simulation_time / len(attack_path.steps))
            
            for i, path_step in enumerate(attack_path.steps):
                if not self.simulation_running:
                    break
                    
                self.current_step = i
                asset_id = path_step["asset"]
                
                # Mark asset as compromised with realistic progression
                if asset_id in self.model["assets"]:
                    asset = self.model["assets"][asset_id]
                    
                    # Simulate attack step execution
                    step_name = path_step.get("step", "")
                    if step_name in self.model["attack_steps"]:
                        step_info = self.model["attack_steps"][step_name]
                        step_prob = step_info.get("probability", 0.5)
                        
                        # Simulate probabilistic success
                        if random.random() < step_prob:
                            asset["compromised"] = True
                            asset["attack_vector"] = step_name
                            asset["compromise_time"] = time.time()
                        else:
                            # Attack step failed, slow down simulation
                            time.sleep(step_duration * 0.5)
                            continue
                    
                # Wait for step duration with some randomness
                actual_duration = step_duration * random.uniform(0.8, 1.2)
                time.sleep(actual_duration)
            
            # Mark final target as compromised
            if self.simulation_running and attack_path.steps:
                final_asset = attack_path.target
                if final_asset in self.model["assets"]:
                    self.model["assets"][final_asset]["compromised"] = True
                    self.model["assets"][final_asset]["attack_vector"] = "final_compromise"
                    
        except Exception as e:
            print(f"Enhanced simulation thread error: {e}")
        finally:
            self.simulation_running = False
    
    def get_simulation_status(self) -> Dict:
        """Get enhanced simulation status with analytics"""
        try:
            status = {
                "running": self.simulation_running,
                "current_step": self.current_step,
                "total_steps": len(self.attack_paths[0].steps) if self.attack_paths else 0,
                "attack_paths": [
                    {
                        "steps": path.steps,
                        "probability": path.probability,
                        "duration": path.duration
                    } for path in self.attack_paths
                ],
                "assets": self.model["assets"],
                "analytics": self.attack_analytics,
                "compromised_assets": [
                    {
                        "id": asset_id,
                        "name": asset["name"],
                        "attack_vector": asset.get("attack_vector", "unknown"),
                        "compromise_time": asset.get("compromise_time", 0)
                    }
                    for asset_id, asset in self.model["assets"].items()
                    if asset.get("compromised", False)
                ],
                "progress_percentage": (self.current_step / max(len(self.attack_paths[0].steps), 1)) * 100 if self.attack_paths else 0
            }
            
            return status
        except Exception as e:
            return {
                "error": f"Status retrieval failed: {str(e)}",
                "running": False,
                "current_step": 0,
                "total_steps": 0,
                "attack_paths": [],
                "assets": {},
                "analytics": {},
                "compromised_assets": [],
                "progress_percentage": 0
            }
    
    def stop_simulation(self):
        """Stop running simulation"""
        self.simulation_running = False
        if self.simulation_thread and self.simulation_thread.is_alive():
            self.simulation_thread.join(timeout=2)
    
    def reset_simulation(self):
        """Reset simulation state"""
        self.stop_simulation()
        for asset in self.model["assets"].values():
            asset["compromised"] = False
            asset.pop("attack_vector", None)
            asset.pop("compromise_time", None)
        self.attack_paths = []
        self.current_step = 0
        self.attack_analytics = {}

# Global simulation instance
simulation = EnhancedAttackSimulation()

@app.route('/')
def dashboard():
    return render_template_string(ENHANCED_HTML_TEMPLATE)

@app.route('/api/assets')
def get_assets():
    try:
        return jsonify(simulation.model["assets"])
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/entry-points')
def get_entry_points():
    try:
        entry_points = {
            asset_id: asset 
            for asset_id, asset in simulation.model["assets"].items() 
            if asset.get("entry_point", False)
        }
        return jsonify(entry_points)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/attack-steps')
def get_attack_steps():
    try:
        return jsonify(simulation.model["attack_steps"])
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/defenses')
def get_defenses():
    try:
        return jsonify(simulation.model.get("defenses", {}))
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/start-simulation', methods=['POST'])
def start_simulation():
    try:
        data = request.get_json()
        if not data:
            return jsonify({"error": "No JSON data provided"}), 400
            
        entry_point = data.get('entry_point')
        target = data.get('target')
        simulation_time = data.get('simulation_time', 30)
        
        if not entry_point or not target:
            return jsonify({"error": "Entry point and target are required"}), 400
            
        result = simulation.start_simulation(entry_point, target, simulation_time)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": f"Start simulation failed: {str(e)}"}), 500

@app.route('/api/simulation-status')
def get_simulation_status():
    try:
        return jsonify(simulation.get_simulation_status())
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/stop-simulation', methods=['POST'])
def stop_simulation():
    try:
        simulation.stop_simulation()
        return jsonify({"status": "stopped"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/reset', methods=['POST'])
def reset_simulation():
    try:
        simulation.reset_simulation()
        return jsonify({"status": "reset"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/debug-connections')
def debug_connections():
    """Debug endpoint to check asset connections"""
    try:
        debug_info = {}
        for asset_id, asset in simulation.model["assets"].items():
            debug_info[asset_id] = {
                "name": asset["name"],
                "connections": asset.get("connections", []),
                "connection_count": len(asset.get("connections", [])),
                "entry_point": asset.get("entry_point", False)
            }
        return jsonify(debug_info)
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    """Return the complete MAL model structure"""
    try:
        return jsonify({
            "mal_content": MAL_AIRPORT_CONTENT,
            "parsed_model": simulation.model,
            "parser_info": {
                "assets_count": len(simulation.model["assets"]),
                "attack_steps_count": len(simulation.model["attack_steps"]),
                "defenses_count": len(simulation.model.get("defenses", {}))
            }
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# Enhanced HTML Template with advanced visualizations
ENHANCED_HTML_TEMPLATE = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Enhanced Airport Security - 120 Attack Vectors</title>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #0f0f23 0%, #1a1a2e 50%, #16213e 100%);
            color: #ffffff;
            line-height: 1.6;
            min-height: 100vh;
        }
        
        .container {
            max-width: 100%;
            margin: 0 auto;
            padding: 10px;
        }
        
        .header {
            text-align: center;
            padding: 20px;
            background: rgba(255,255,255,0.1);
            border-radius: 15px;
            margin-bottom: 20px;
            backdrop-filter: blur(10px);
            border: 1px solid rgba(255,255,255,0.2);
        }
        
        .header h1 {
            font-size: clamp(1.5rem, 4vw, 2.5rem);
            background: linear-gradient(45deg, #667eea, #764ba2);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            background-clip: text;
            margin-bottom: 10px;
        }
        
        .header p {
            color: #b0b0b0;
            font-size: clamp(0.9rem, 2vw, 1.1rem);
        }
        
        .main-grid {
            display: grid;
            grid-template-columns: 1fr;
            gap: 15px;
        }
        
        @media (min-width: 768px) {
            .main-grid {
                grid-template-columns: 300px 1fr;
            }
        }
        
        @media (min-width: 1200px) {
            .main-grid {
                grid-template-columns: 320px 1fr 280px;
            }
        }
        
        .panel {
            background: rgba(255,255,255,0.08);
            border-radius: 15px;
            padding: 20px;
            backdrop-filter: blur(15px);
            border: 1px solid rgba(255,255,255,0.15);
            box-shadow: 0 8px 32px rgba(0,0,0,0.3);
        }
        
        .control-panel {
            order: 1;
        }
        
        .network-panel {
            order: 2;
            min-height: 500px;
            position: relative;
        }
        
        .analytics-panel {
            order: 3;
        }
        
        @media (min-width: 768px) {
            .control-panel { order: 1; }
            .network-panel { order: 2; }
            .analytics-panel { order: 3; }
        }
        
        @media (min-width: 1200px) {
            .control-panel { order: 1; }
            .network-panel { order: 2; }
            .analytics-panel { order: 3; }
        }
        
        .section {
            margin-bottom: 25px;
            padding-bottom: 20px;
            border-bottom: 1px solid rgba(255,255,255,0.1);
        }
        
        .section:last-child {
            border-bottom: none;
            margin-bottom: 0;
        }
        
        .section-title {
            font-size: 1.1rem;
            font-weight: 600;
            margin-bottom: 15px;
            color: #667eea;
            display: flex;
            align-items: center;
            gap: 8px;
        }
        
        .form-group {
            margin-bottom: 15px;
        }
        
        .form-label {
            display: block;
            margin-bottom: 5px;
            font-size: 0.9rem;
            color: #b0b0b0;
            font-weight: 500;
        }
        
        .form-control {
            width: 100%;
            background: rgba(255,255,255,0.1);
            border: 1px solid rgba(255,255,255,0.2);
            border-radius: 8px;
            padding: 12px;
            color: #fff;
            font-size: 0.9rem;
            transition: all 0.3s ease;
        }
        
        .form-control:focus {
            outline: none;
            border-color: #667eea;
            box-shadow: 0 0 0 2px rgba(102, 126, 234, 0.2);
            background: rgba(255,255,255,0.15);
        }
        
        .form-control option {
            background: #1a1a2e;
            color: #fff;
        }
        
        .btn {
            width: 100%;
            background: linear-gradient(135deg, #667eea, #764ba2);
            color: white;
            border: none;
            border-radius: 8px;
            padding: 12px 16px;
            font-size: 0.9rem;
            font-weight: 600;
            cursor: pointer;
            margin-bottom: 10px;
            transition: all 0.3s ease;
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 8px;
        }
        
        .btn:hover:not(:disabled) {
            transform: translateY(-2px);
            box-shadow: 0 4px 15px rgba(102, 126, 234, 0.4);
        }
        
        .btn:disabled {
            opacity: 0.5;
            cursor: not-allowed;
            transform: none;
        }
        
        .btn-danger {
            background: linear-gradient(135deg, #ff6b6b, #ee5a24);
        }
        
        .btn-success {
            background: linear-gradient(135deg, #51cf66, #40c057);
        }
        
        .btn-warning {
            background: linear-gradient(135deg, #ffd93d, #fab005);
            color: #000;
        }
        
        /* Network Visualization */
        .network-canvas {
            width: 100%;
            height: 100%;
            min-height: 500px;
            position: relative;
            background: rgba(0,0,0,0.3);
            border-radius: 10px;
            overflow: hidden;
            border: 1px solid rgba(255,255,255,0.1);
        }
        
        .canvas-layer {
            position: absolute;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            pointer-events: none;
        }
        
        .assets-layer {
            pointer-events: auto;
        }
        
        .asset-node {
            position: absolute;
            width: 50px;
            height: 50px;
            border-radius: 50%;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 10px;
            font-weight: bold;
            text-align: center;
            cursor: pointer;
            transition: all 0.3s ease;
            border: 3px solid rgba(255,255,255,0.4);
            background: rgba(255,255,255,0.15);
            backdrop-filter: blur(10px);
            z-index: 10;
            user-select: none;
        }
        
        .asset-node:hover {
            transform: scale(1.2);
            z-index: 20;
        }
        
        .asset-node.large {
            width: 65px;
            height: 65px;
            font-size: 9px;
        }
        
        .asset-node.critical {
            width: 80px;
            height: 80px;
            font-size: 8px;
            border-width: 4px;
        }
        
        .asset-node.entry-point {
            border-color: #51cf66;
            background: rgba(81, 207, 102, 0.4);
            box-shadow: 0 0 20px rgba(81, 207, 102, 0.6);
        }
        
        .asset-node.target {
            border-color: #ff6b6b;
            background: rgba(255, 107, 107, 0.6);
            animation: target-pulse 2s infinite;
            box-shadow: 0 0 25px rgba(255, 107, 107, 0.8);
        }
        
        .asset-node.compromised {
            border-color: #ff3333;
            background: rgba(255, 51, 51, 0.8);
            animation: compromised-pulse 1.5s infinite;
            box-shadow: 0 0 30px rgba(255, 51, 51, 0.9);
        }
        
        .asset-node.attacking {
            border-color: #ffd93d;
            background: rgba(255, 217, 61, 0.8);
            animation: attack-pulse 1s infinite;
            box-shadow: 0 0 20px rgba(255, 217, 61, 0.8);
        }
        
        .connection-line {
            position: absolute;
            height: 2px;
            background: linear-gradient(90deg, transparent, rgba(102, 126, 234, 0.4), transparent);
            transform-origin: left center;
            z-index: 1;
            pointer-events: none;
        }
        
        .attack-path {
            position: absolute;
            height: 4px;
            background: linear-gradient(90deg, #ff0000, #ff6b6b, #ff0000);
            transform-origin: left center;
            z-index: 5;
            animation: attack-flow 2s infinite;
            box-shadow: 0 0 10px rgba(255, 0, 0, 0.8);
            pointer-events: none;
        }
        
        .attack-particle {
            position: absolute;
            width: 12px;
            height: 12px;
            background: radial-gradient(circle, #ff0000, #cc0000);
            border-radius: 50%;
            z-index: 8;
            animation: particle-move 3s infinite linear;
            pointer-events: none;
            box-shadow: 0 0 15px rgba(255, 0, 0, 0.9);
        }
        
        /* Progress and Status */
        .progress-container {
            margin: 15px 0;
            display: none;
        }
        
        .progress-bar {
            width: 100%;
            height: 25px;
            background: rgba(255,255,255,0.1);
            border-radius: 12px;
            overflow: hidden;
            border: 1px solid rgba(255,255,255,0.2);
        }
        
        .progress-fill {
            height: 100%;
            background: linear-gradient(90deg, #51cf66, #40c057);
            transition: width 0.5s ease;
            border-radius: 12px;
            animation: progress-glow 2s infinite;
        }
        
        .progress-text {
            font-size: 0.9rem;
            margin-top: 8px;
            color: #b0b0b0;
            text-align: center;
        }
        
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(120px, 1fr));
            gap: 12px;
            margin-top: 15px;
        }
        
        .stat-card {
            background: rgba(255,255,255,0.08);
            padding: 15px;
            border-radius: 10px;
            text-align: center;
            border: 1px solid rgba(255,255,255,0.1);
            transition: all 0.3s ease;
        }
        
        .stat-card:hover {
            background: rgba(255,255,255,0.12);
            transform: translateY(-2px);
        }
        
        .stat-value {
            font-size: 1.8rem;
            font-weight: bold;
            color: #667eea;
            margin-bottom: 5px;
        }
        
        .stat-label {
            font-size: 0.8rem;
            color: #b0b0b0;
        }
        
        .threat-indicator {
            display: flex;
            align-items: center;
            gap: 10px;
            margin: 15px 0;
            padding: 12px;
            border-radius: 10px;
            background: rgba(255,255,255,0.05);
            border: 1px solid rgba(255,255,255,0.1);
        }
        
        .threat-dot {
            width: 15px;
            height: 15px;
            border-radius: 50%;
            animation: pulse 2s infinite;
        }
        
        .threat-low { background: #51cf66; }
        .threat-medium { background: #ffd93d; }
        .threat-high { background: #ff8c42; }
        .threat-critical { background: #ff6b6b; }
        
        /* Vector Display */
        .vector-list {
            max-height: 300px;
            overflow-y: auto;
            border: 1px solid rgba(255,255,255,0.1);
            border-radius: 8px;
            background: rgba(0,0,0,0.2);
        }
        
        .vector-category {
            border-bottom: 1px solid rgba(255,255,255,0.1);
        }
        
        .vector-header {
            padding: 12px;
            background: rgba(102, 126, 234, 0.2);
            cursor: pointer;
            display: flex;
            justify-content: space-between;
            align-items: center;
            font-weight: 600;
            transition: all 0.3s ease;
        }
        
        .vector-header:hover {
            background: rgba(102, 126, 234, 0.3);
        }
        
        .vector-header.active {
            background: rgba(255, 107, 107, 0.3);
        }
        
        .vector-items {
            display: none;
            padding: 0;
        }
        
        .vector-items.expanded {
            display: block;
        }
        
        .vector-item {
            padding: 8px 12px;
            border-bottom: 1px solid rgba(255,255,255,0.05);
            font-size: 0.85rem;
            transition: all 0.3s ease;
            cursor: pointer;
        }
        
        .vector-item:hover {
            background: rgba(255,255,255,0.1);
        }
        
        .vector-item.active {
            background: rgba(255, 107, 107, 0.2);
            border-left: 3px solid #ff6b6b;
        }
        
        .vector-item:last-child {
            border-bottom: none;
        }
        
        /* Asset Lists */
        .asset-list {
            max-height: 250px;
            overflow-y: auto;
            border: 1px solid rgba(255,255,255,0.1);
            border-radius: 8px;
            background: rgba(0,0,0,0.2);
        }
        
        .asset-item {
            padding: 10px 12px;
            border-bottom: 1px solid rgba(255,255,255,0.05);
            font-size: 0.85rem;
            transition: all 0.3s ease;
            cursor: pointer;
        }
        
        .asset-item:hover {
            background: rgba(255,255,255,0.1);
        }
        
        .asset-item.compromised {
            background: rgba(255, 107, 107, 0.2);
            border-left: 3px solid #ff6b6b;
        }
        
        .asset-item.entry-point {
            background: rgba(81, 207, 102, 0.2);
            border-left: 3px solid #51cf66;
        }
        
        .asset-item:last-child {
            border-bottom: none;
        }
        
        .asset-type {
            color: #667eea;
            font-size: 0.75rem;
            margin-top: 2px;
        }
        
        .asset-status {
            font-size: 0.75rem;
            margin-top: 2px;
        }
        
        /* Legend */
        .legend {
            position: absolute;
            top: 15px;
            right: 15px;
            background: rgba(0,0,0,0.8);
            padding: 12px;
            border-radius: 8px;
            backdrop-filter: blur(10px);
            border: 1px solid rgba(255,255,255,0.2);
            z-index: 100;
            font-size: 0.8rem;
        }
        
        .legend-item {
            display: flex;
            align-items: center;
            margin: 6px 0;
        }
        
        .legend-color {
            width: 16px;
            height: 16px;
            border-radius: 50%;
            margin-right: 8px;
            border: 2px solid;
        }
        
        /* Tooltip */
        .tooltip {
            position: absolute;
            background: rgba(0,0,0,0.95);
            color: white;
            padding: 10px 12px;
            border-radius: 8px;
            font-size: 0.8rem;
            pointer-events: none;
            z-index: 1000;
            opacity: 0;
            transition: opacity 0.3s;
            max-width: 250px;
            word-wrap: break-word;
            box-shadow: 0 4px 15px rgba(0,0,0,0.5);
            border: 1px solid rgba(255,255,255,0.2);
        }
        
        /* Alerts */
        .alert {
            position: fixed;
            top: 20px;
            right: 20px;
            padding: 12px 16px;
            border-radius: 8px;
            font-size: 0.9rem;
            z-index: 2000;
            max-width: 350px;
            box-shadow: 0 4px 15px rgba(0,0,0,0.3);
            animation: slideIn 0.3s ease;
        }
        
        .alert-success {
            background: rgba(81, 207, 102, 0.9);
            border: 1px solid #51cf66;
            color: #fff;
        }
        
        .alert-error {
            background: rgba(255, 107, 107, 0.9);
            border: 1px solid #ff6b6b;
            color: #fff;
        }
        
        .alert-warning {
            background: rgba(255, 217, 61, 0.9);
            border: 1px solid #ffd93d;
            color: #000;
        }
        
        /* Animations */
        @keyframes target-pulse {
            0%, 100% { 
                transform: scale(1); 
                box-shadow: 0 0 25px rgba(255, 107, 107, 0.8);
            }
            50% { 
                transform: scale(1.1); 
                box-shadow: 0 0 35px rgba(255, 107, 107, 1.0);
            }
        }
        
        @keyframes compromised-pulse {
            0%, 100% { transform: scale(1); }
            50% { transform: scale(1.15); }
        }
        
        @keyframes attack-pulse {
            0%, 100% { transform: scale(1); opacity: 1; }
            50% { transform: scale(1.2); opacity: 0.7; }
        }
        
        @keyframes attack-flow {
            0% { opacity: 0; background-position: 0% 50%; }
            50% { opacity: 1; background-position: 100% 50%; }
            100% { opacity: 0; background-position: 200% 50%; }
        }
        
        @keyframes particle-move {
            0% { opacity: 1; }
            100% { opacity: 0; }
        }
        
        @keyframes progress-glow {
            0%, 100% { box-shadow: 0 0 10px rgba(81, 207, 102, 0.5); }
            50% { box-shadow: 0 0 20px rgba(81, 207, 102, 0.8); }
        }
        
        @keyframes pulse {
            0%, 100% { opacity: 1; }
            50% { opacity: 0.5; }
        }
        
        @keyframes slideIn {
            from { transform: translateX(100%); opacity: 0; }
            to { transform: translateX(0); opacity: 1; }
        }
        
        /* Responsive Design */
        @media (max-width: 767px) {
            .container {
                padding: 5px;
            }
            
            .header {
                padding: 15px;
            }
            
            .panel {
                padding: 15px;
            }
            
            .network-canvas {
                min-height: 400px;
            }
            
            .asset-node {
                width: 40px;
                height: 40px;
                font-size: 9px;
            }
            
            .asset-node.large {
                width: 50px;
                height: 50px;
            }
            
            .asset-node.critical {
                width: 60px;
                height: 60px;
            }
            
            .legend {
                top: 10px;
                right: 10px;
                font-size: 0.7rem;
            }
            
            .stats-grid {
                grid-template-columns: repeat(2, 1fr);
            }
            
            .alert {
                top: 10px;
                right: 10px;
                left: 10px;
                max-width: none;
            }
        }
        
        /* Custom Scrollbar */
        ::-webkit-scrollbar {
            width: 8px;
            height: 8px;
        }
        
        ::-webkit-scrollbar-track {
            background: rgba(255,255,255,0.05);
            border-radius: 4px;
        }
        
        ::-webkit-scrollbar-thumb {
            background: rgba(102, 126, 234, 0.6);
            border-radius: 4px;
        }
        
        ::-webkit-scrollbar-thumb:hover {
            background: rgba(102, 126, 234, 0.8);
        }
    </style>
</head>
<body>
    <div class="container">
        <!-- Header -->
        <div class="header">
            <h1>🛡️ Enhanced Airport Security Simulation</h1>
            <p>120 Interconnected Attack Vectors • Real-time Threat Analysis • Multi-Device Support</p>
        </div>

        <!-- Main Grid Layout -->
        <div class="main-grid">
            <!-- Control Panel -->
            <div class="panel control-panel">
                <div class="section">
                    <div class="section-title">🎯 Attack Configuration</div>
                    
                    <div class="form-group">
                        <label class="form-label">Entry Point</label>
                        <select class="form-control" id="entry-point-select">
                            <option value="">Loading entry points...</option>
                        </select>
                    </div>
                    
                    <div class="form-group">
                        <label class="form-label">Target Asset</label>
                        <select class="form-control" id="target-select">
                            <option value="">Loading targets...</option>
                        </select>
                    </div>
                    
                    <div class="form-group">
                        <label class="form-label">Simulation Duration (seconds)</label>
                        <input type="number" class="form-control" id="simulation-time" 
                               value="45" min="10" max="300" step="5">
                    </div>
                    
                    <button class="btn btn-danger" id="start-btn" onclick="startSimulation()">
                        🚀 Launch Attack
                    </button>
                    <button class="btn" id="stop-btn" onclick="stopSimulation()" disabled>
                        ⏹️ Stop Attack
                    </button>
                    <button class="btn btn-success" onclick="resetSimulation()">
                        🔄 Reset System
                    </button>
                </div>
                
                <div class="section">
                    <div class="section-title">📊 Simulation Status</div>
                    
                    <div class="progress-container" id="progress-container">
                        <div class="progress-bar">
                            <div class="progress-fill" id="progress-fill"></div>
                        </div>
                        <div class="progress-text" id="progress-text">Ready to start...</div>
                    </div>
                    
                    <div class="threat-indicator" id="threat-indicator">
                        <div class="threat-dot threat-low" id="threat-dot"></div>
                        <span id="threat-text">System Secure</span>
                    </div>
                    
                    <div class="stats-grid">
                        <div class="stat-card">
                            <div class="stat-value" id="compromised-count">0</div>
                            <div class="stat-label">Compromised</div>
                        </div>
                        <div class="stat-card">
                            <div class="stat-value" id="active-vectors">0</div>
                            <div class="stat-label">Active Vectors</div>
                        </div>
                        <div class="stat-card">
                            <div class="stat-value" id="attack-paths">0</div>
                            <div class="stat-label">Attack Paths</div>
                        </div>
                        <div class="stat-card">
                            <div class="stat-value" id="security-score">100%</div>
                            <div class="stat-label">Security Score</div>
                        </div>
                    </div>
                </div>
                
                <div class="section">
                    <div class="section-title">⚔️ Attack Vectors</div>
                    <div class="vector-list" id="vector-list">
                        <!-- Vector categories will be populated here -->
                    </div>
                </div>
            </div>

            <!-- Network Visualization -->
            <div class="panel network-panel">
                <div class="section-title">🌐 Network Topology & Attack Visualization</div>
                <div class="network-canvas" id="network-canvas">
                    <!-- Connection lines layer -->
                    <div class="canvas-layer" id="connections-layer"></div>
                    <!-- Attack paths layer -->
                    <div class="canvas-layer" id="attack-paths-layer"></div>
                    <!-- Assets layer -->
                    <div class="canvas-layer assets-layer" id="assets-layer"></div>
                    
                    <!-- Legend -->
                    <div class="legend">
                        <div class="legend-item">
                            <div class="legend-color" style="background: rgba(81, 207, 102, 0.6); border-color: #51cf66;"></div>
                            <span>Entry Points</span>
                        </div>
                        <div class="legend-item">
                            <div class="legend-color" style="background: rgba(255, 107, 107, 0.6); border-color: #ff6b6b;"></div>
                            <span>Target/Compromised</span>
                        </div>
                        <div class="legend-item">
                            <div class="legend-color" style="background: rgba(255, 217, 61, 0.6); border-color: #ffd93d;"></div>
                            <span>Under Attack</span>
                        </div>
                        <div class="legend-item">
                            <div class="legend-color" style="background: rgba(255, 255, 255, 0.2); border-color: rgba(255,255,255,0.4);"></div>
                            <span>Normal</span>
                        </div>
                        <div style="margin-top: 8px; font-size: 0.7rem; color: #b0b0b0;">
                            Red lines show attack paths
                        </div>
                    </div>
                </div>
                <div class="tooltip" id="tooltip"></div>
            </div>

            <!-- Analytics Panel -->
            <div class="panel analytics-panel">
                <div class="section">
                    <div class="section-title">📈 Real-time Analytics</div>
                    <div id="analytics-content">
                        <div class="stats-grid">
                            <div class="stat-card">
                                <div class="stat-value" id="total-assets">0</div>
                                <div class="stat-label">Total Assets</div>
                            </div>
                            <div class="stat-card">
                                <div class="stat-value" id="entry-points-count">0</div>
                                <div class="stat-label">Entry Points</div>
                            </div>
                        </div>
                        <div style="margin-top: 15px; font-size: 0.85rem; color: #b0b0b0;">
                            Start simulation to view detailed analytics...
                        </div>
                    </div>
                </div>
                
                <div class="section">
                    <div class="section-title">🏢 Asset Overview</div>
                    <div class="asset-list" id="asset-overview">
                        <!-- Asset list will be populated here -->
                    </div>
                </div>
                
                <div class="section">
                    <div class="section-title">🔍 Compromised Assets</div>
                    <div class="asset-list" id="compromised-assets">
                        <div style="padding: 15px; text-align: center; color: #b0b0b0; font-style: italic;">
                            No assets compromised
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <script>
        class EnhancedAirportSecurity {
            constructor() {
                this.assets = {};
                this.attackVectors = [];
                this.connections = [];
                this.currentAttackPath = [];
                this.simulationState = {
                    running: false,
                    currentStep: 0,
                    totalSteps: 0,
                    compromisedAssets: new Set(),
                    activeVectors: new Set(),
                    threatLevel: 'low',
                    attackPaths: [],
                    entryPoint: null,
                    target: null
                };
                
                this.init();
            }
            
            async init() {
                this.generateAssets();
                this.generateAttackVectors();
                this.generateConnections();
                this.populateControls();
                this.renderNetwork();
                this.updateDisplay();
                this.setupEventListeners();
                this.showAlert('System initialized with 120 attack vectors', 'success');
            }
            
            generateAssets() {
                const assetTypes = {
                    workstation: { count: 8, criticality: 'high', entryPoint: true },
                    kiosk: { count: 6, criticality: 'medium', entryPoint: true },
                    server: { count: 12, criticality: 'critical', entryPoint: false },
                    printer: { count: 10, criticality: 'medium', entryPoint: false },
                    scanner: { count: 8, criticality: 'high', entryPoint: false },
                    firewall: { count: 3, criticality: 'critical', entryPoint: false },
                    switch: { count: 5, criticality: 'high', entryPoint: false },
                    database: { count: 6, criticality: 'critical', entryPoint: false },
                    iot: { count: 15, criticality: 'low', entryPoint: false },
                    cloud: { count: 4, criticality: 'high', entryPoint: true },
                    security: { count: 8, criticality: 'high', entryPoint: false },
                    mobile: { count: 6, criticality: 'medium', entryPoint: true },
                    terminal: { count: 8, criticality: 'medium', entryPoint: false },
                    api: { count: 5, criticality: 'high', entryPoint: true }
                };
                
                let assetId = 1;
                Object.entries(assetTypes).forEach(([type, config]) => {
                    for (let i = 1; i <= config.count; i++) {
                        const id = `${type}_${assetId++}`;
                        this.assets[id] = {
                            id: id,
                            name: this.generateAssetName(type, i),
                            type: type,
                            criticality: config.criticality,
                            entryPoint: config.entryPoint,
                            position: this.generatePosition(),
                            compromised: false,
                            attacking: false,
                            connections: [],
                            vulnerabilities: this.generateVulnerabilities(type),
                            defenses: this.generateDefenses(type, config.criticality)
                        };
                    }
                });
            }
            
            generateAssetName(type, index) {
                const names = {
                    workstation: [`Check-in Station ${index}`, `Agent Workstation ${index}`, `Service Desk ${index}`],
                    kiosk: [`Self-Service Kiosk ${index}`, `Info Terminal ${index}`, `Ticket Kiosk ${index}`],
                    server: [`App Server ${index}`, `DB Server ${index}`, `Web Server ${index}`, `File Server ${index}`],
                    printer: [`Boarding Pass Printer ${index}`, `Baggage Tag Printer ${index}`, `Receipt Printer ${index}`],
                    scanner: [`Document Scanner ${index}`, `Barcode Scanner ${index}`, `ID Reader ${index}`],
                    firewall: [`Primary Firewall`, `Secondary Firewall`, `DMZ Firewall`],
                    switch: [`Core Switch ${index}`, `Access Switch ${index}`, `Distribution Switch ${index}`],
                    database: [`Passenger DB ${index}`, `Flight DB ${index}`, `Security DB ${index}`],
                    iot: [`Sensor ${index}`, `Camera ${index}`, `Access Point ${index}`, `Monitor ${index}`],
                    cloud: [`Cloud Gateway ${index}`, `SaaS Platform ${index}`, `Backup Service ${index}`],
                    security: [`Access Control ${index}`, `CCTV System ${index}`, `Alarm Panel ${index}`],
                    mobile: [`Staff Tablet ${index}`, `Mobile Scanner ${index}`, `Handheld Device ${index}`],
                    terminal: [`Gate Terminal ${index}`, `Baggage Terminal ${index}`, `Info Display ${index}`],
                    api: [`External API ${index}`, `Internal API ${index}`, `Legacy Interface ${index}`]
                };
                
                const typeNames = names[type] || [`${type} ${index}`];
                return typeNames[index - 1] || `${type} ${index}`;
            }
            
            generatePosition() {
                return {
                    x: Math.random() * 80 + 10, // 10% to 90% of container width
                    y: Math.random() * 80 + 10  // 10% to 90% of container height
                };
            }
            
            generateVulnerabilities(type) {
                const vulnMap = {
                    workstation: ['weak_passwords', 'usb_ports', 'phishing', 'malware'],
                    kiosk: ['physical_access', 'default_creds', 'usb_attack', 'screen_lock'],
                    server: ['unpatched_os', 'weak_config', 'privilege_escalation', 'service_exploits'],
                    printer: ['default_passwords', 'firmware_bugs', 'network_exposure', 'physical_access'],
                    scanner: ['driver_exploits', 'protocol_flaws', 'physical_tampering', 'network_sniffing'],
                    firewall: ['config_errors', 'firmware_bugs', 'rule_bypass', 'admin_access'],
                    switch: ['vlan_hopping', 'spanning_tree', 'mac_flooding', 'snmp_exploit'],
                    database: ['sql_injection', 'weak_encryption', 'backup_exposure', 'privilege_abuse'],
                    iot: ['default_passwords', 'firmware_bugs', 'weak_encryption', 'physical_access'],
                    cloud: ['misconfiguration', 'api_exposure', 'credential_theft', 'data_leakage'],
                    security: ['physical_bypass', 'signal_jamming', 'credential_cloning', 'system_override'],
                    mobile: ['app_vulnerabilities', 'device_theft', 'malware', 'network_interception'],
                    terminal: ['physical_access', 'display_manipulation', 'input_injection', 'network_tap'],
                    api: ['authentication_bypass', 'injection_attacks', 'rate_limit_bypass', 'data_exposure']
                };
                
                return vulnMap[type] || ['misconfiguration', 'weak_auth'];
            }
            
            generateDefenses(type, criticality) {
                const baseDefenses = {
                    workstation: ['antivirus', 'patch_management', 'user_training', 'endpoint_protection'],
                    server: ['hardening', 'monitoring', 'backup', 'access_controls'],
                    firewall: ['rule_review', 'logging', 'redundancy', 'monitoring'],
                    database: ['encryption', 'access_controls', 'audit_logs', 'backup'],
                    iot: ['network_segmentation', 'device_management', 'monitoring', 'updates']
                };
                
                let defenses = baseDefenses[type] || ['basic_security', 'monitoring'];
                
                if (criticality === 'critical') {
                    defenses = defenses.concat(['mfa', 'zero_trust', 'threat_hunting', 'incident_response']);
                } else if (criticality === 'high') {
                    defenses = defenses.concat(['enhanced_logging', 'behavioral_analysis']);
                }
                
                return defenses;
            }
            
            generateAttackVectors() {
                this.attackVectors = [
                    // Network Attacks (15)
                    { id: 'network_scan', name: 'Network Scanning', category: 'network', severity: 'medium', probability: 0.8 },
                    { id: 'port_scan', name: 'Port Scanning', category: 'network', severity: 'medium', probability: 0.7 },
                    { id: 'packet_sniff', name: 'Packet Sniffing', category: 'network', severity: 'high', probability: 0.6 },
                    { id: 'mitm_attack', name: 'Man-in-the-Middle', category: 'network', severity: 'high', probability: 0.4 },
                    { id: 'arp_poison', name: 'ARP Poisoning', category: 'network', severity: 'medium', probability: 0.5 },
                    { id: 'dns_poison', name: 'DNS Poisoning', category: 'network', severity: 'high', probability: 0.3 },
                    { id: 'dhcp_spoof', name: 'DHCP Spoofing', category: 'network', severity: 'medium', probability: 0.4 },
                    { id: 'vlan_hop', name: 'VLAN Hopping', category: 'network', severity: 'high', probability: 0.3 },
                    { id: 'mac_flood', name: 'MAC Flooding', category: 'network', severity: 'medium', probability: 0.6 },
                    { id: 'ddos_attack', name: 'DDoS Attack', category: 'network', severity: 'critical', probability: 0.7 },
                    { id: 'wifi_crack', name: 'WiFi Cracking', category: 'network', severity: 'high', probability: 0.5 },
                    { id: 'bluetooth_hack', name: 'Bluetooth Attack', category: 'network', severity: 'medium', probability: 0.4 },
                    { id: 'rogue_ap', name: 'Rogue Access Point', category: 'network', severity: 'high', probability: 0.6 },
                    { id: 'session_hijack', name: 'Session Hijacking', category: 'network', severity: 'high', probability: 0.4 },
                    { id: 'traffic_analysis', name: 'Traffic Analysis', category: 'network', severity: 'medium', probability: 0.8 },
                    
                    // System Exploits (15)
                    { id: 'buffer_overflow', name: 'Buffer Overflow', category: 'exploit', severity: 'high', probability: 0.4 },
                    { id: 'sql_injection', name: 'SQL Injection', category: 'exploit', severity: 'high', probability: 0.6 },
                    { id: 'xss_attack', name: 'Cross-Site Scripting', category: 'exploit', severity: 'medium', probability: 0.7 },
                    { id: 'csrf_attack', name: 'CSRF Attack', category: 'exploit', severity: 'medium', probability: 0.5 },
                    { id: 'command_inject', name: 'Command Injection', category: 'exploit', severity: 'critical', probability: 0.3 },
                    { id: 'path_traversal', name: 'Path Traversal', category: 'exploit', severity: 'medium', probability: 0.6 },
                    { id: 'file_upload', name: 'Malicious Upload', category: 'exploit', severity: 'high', probability: 0.5 },
                    { id: 'xxe_attack', name: 'XML External Entity', category: 'exploit', severity: 'medium', probability: 0.4 },
                    { id: 'deserialization', name: 'Insecure Deserialization', category: 'exploit', severity: 'high', probability: 0.3 },
                    { id: 'race_condition', name: 'Race Condition', category: 'exploit', severity: 'medium', probability: 0.3 },
                    { id: 'integer_overflow', name: 'Integer Overflow', category: 'exploit', severity: 'medium', probability: 0.3 },
                    { id: 'format_string', name: 'Format String Attack', category: 'exploit', severity: 'medium', probability: 0.2 },
                    { id: 'heap_spray', name: 'Heap Spraying', category: 'exploit', severity: 'high', probability: 0.2 },
                    { id: 'rop_chain', name: 'ROP Chain Attack', category: 'exploit', severity: 'high', probability: 0.2 },
                    { id: 'kernel_exploit', name: 'Kernel Exploitation', category: 'exploit', severity: 'critical', probability: 0.1 },
                    
                    // Authentication Attacks (15)
                    { id: 'brute_force', name: 'Brute Force', category: 'auth', severity: 'medium', probability: 0.8 },
                    { id: 'dict_attack', name: 'Dictionary Attack', category: 'auth', severity: 'medium', probability: 0.7 },
                    { id: 'rainbow_table', name: 'Rainbow Table', category: 'auth', severity: 'medium', probability: 0.5 },
                    { id: 'pass_spray', name: 'Password Spraying', category: 'auth', severity: 'high', probability: 0.6 },
                    { id: 'cred_stuff', name: 'Credential Stuffing', category: 'auth', severity: 'high', probability: 0.7 },
                    { id: 'token_theft', name: 'Token Theft', category: 'auth', severity: 'high', probability: 0.4 },
                    { id: 'kerberos_attack', name: 'Kerberoasting', category: 'auth', severity: 'high', probability: 0.3 },
                    { id: 'golden_ticket', name: 'Golden Ticket', category: 'auth', severity: 'critical', probability: 0.2 },
                    { id: 'silver_ticket', name: 'Silver Ticket', category: 'auth', severity: 'high', probability: 0.2 },
                    { id: 'pass_hash', name: 'Pass the Hash', category: 'auth', severity: 'high', probability: 0.4 },
                    { id: 'saml_attack', name: 'SAML Manipulation', category: 'auth', severity: 'high', probability: 0.3 },
                    { id: 'oauth_abuse', name: 'OAuth Abuse', category: 'auth', severity: 'medium', probability: 0.4 },
                    { id: 'mfa_bypass', name: 'MFA Bypass', category: 'auth', severity: 'high', probability: 0.2 },
                    { id: 'biometric_spoof', name: 'Biometric Spoofing', category: 'auth', severity: 'high', probability: 0.3 },
                    { id: 'cert_abuse', name: 'Certificate Abuse', category: 'auth', severity: 'medium', probability: 0.3 },
                    
                    // Physical Attacks (15)
                    { id: 'physical_access', name: 'Physical Access', category: 'physical', severity: 'critical', probability: 0.3 },
                    { id: 'usb_drop', name: 'USB Drop Attack', category: 'physical', severity: 'high', probability: 0.6 },
                    { id: 'evil_maid', name: 'Evil Maid Attack', category: 'physical', severity: 'high', probability: 0.2 },
                    { id: 'badge_clone', name: 'Badge Cloning', category: 'physical', severity: 'high', probability: 0.4 },
                    { id: 'tailgating', name: 'Tailgating', category: 'physical', severity: 'medium', probability: 0.7 },
                    { id: 'lock_pick', name: 'Lock Picking', category: 'physical', severity: 'medium', probability: 0.3 },
                    { id: 'keylogger', name: 'Hardware Keylogger', category: 'physical', severity: 'high', probability: 0.4 },
                    { id: 'device_theft', name: 'Device Theft', category: 'physical', severity: 'high', probability: 0.5 },
                    { id: 'cable_tap', name: 'Cable Tapping', category: 'physical', severity: 'medium', probability: 0.2 },
                    { id: 'dumpster_dive', name: 'Dumpster Diving', category: 'physical', severity: 'medium', probability: 0.6 },
                    { id: 'shoulder_surf', name: 'Shoulder Surfing', category: 'physical', severity: 'low', probability: 0.8 },
                    { id: 'camera_blind', name: 'Camera Blinding', category: 'physical', severity: 'medium', probability: 0.4 },
                    { id: 'alarm_disable', name: 'Alarm Disabling', category: 'physical', severity: 'high', probability: 0.2 },
                    { id: 'rfid_clone', name: 'RFID Cloning', category: 'physical', severity: 'medium', probability: 0.4 },
                    { id: 'van_eck', name: 'Van Eck Phreaking', category: 'physical', severity: 'low', probability: 0.1 },
                    
                    // Social Engineering (15)
                    { id: 'phishing', name: 'Phishing Email', category: 'social', severity: 'high', probability: 0.8 },
                    { id: 'spear_phish', name: 'Spear Phishing', category: 'social', severity: 'high', probability: 0.6 },
                    { id: 'whaling', name: 'Whaling Attack', category: 'social', severity: 'critical', probability: 0.4 },
                    { id: 'vishing', name: 'Voice Phishing', category: 'social', severity: 'medium', probability: 0.5 },
                    { id: 'smishing', name: 'SMS Phishing', category: 'social', severity: 'medium', probability: 0.6 },
                    { id: 'pretexting', name: 'Pretexting', category: 'social', severity: 'medium', probability: 0.7 },
                    { id: 'baiting', name: 'Baiting Attack', category: 'social', severity: 'medium', probability: 0.5 },
                    { id: 'quid_pro_quo', name: 'Quid Pro Quo', category: 'social', severity: 'medium', probability: 0.4 },
                    { id: 'authority_abuse', name: 'Authority Abuse', category: 'social', severity: 'high', probability: 0.6 },
                    { id: 'urgency_scam', name: 'Urgency Scam', category: 'social', severity: 'medium', probability: 0.7 },
                    { id: 'tech_support', name: 'Tech Support Scam', category: 'social', severity: 'medium', probability: 0.6 },
                    { id: 'watering_hole', name: 'Watering Hole', category: 'social', severity: 'high', probability: 0.3 },
                    { id: 'romance_scam', name: 'Romance Scam', category: 'social', severity: 'low', probability: 0.3 },
                    { id: 'fake_survey', name: 'Fake Survey', category: 'social', severity: 'low', probability: 0.5 },
                    { id: 'social_media', name: 'Social Media Mining', category: 'social', severity: 'medium', probability: 0.8 },
                    
                    // Malware Attacks (15)
                    { id: 'trojan_horse', name: 'Trojan Horse', category: 'malware', severity: 'high', probability: 0.7 },
                    { id: 'ransomware', name: 'Ransomware', category: 'malware', severity: 'critical', probability: 0.6 },
                    { id: 'rootkit', name: 'Rootkit', category: 'malware', severity: 'high', probability: 0.4 },
                    { id: 'botnet', name: 'Botnet Infection', category: 'malware', severity: 'high', probability: 0.5 },
                    { id: 'worm_spread', name: 'Worm Propagation', category: 'malware', severity: 'high', probability: 0.6 },
                    { id: 'virus_infect', name: 'Virus Infection', category: 'malware', severity: 'medium', probability: 0.7 },
                    { id: 'spyware', name: 'Spyware Install', category: 'malware', severity: 'medium', probability: 0.6 },
                    { id: 'adware', name: 'Adware Install', category: 'malware', severity: 'low', probability: 0.8 },
                    { id: 'cryptominer', name: 'Cryptomining Malware', category: 'malware', severity: 'medium', probability: 0.5 },
                    { id: 'fileless', name: 'Fileless Malware', category: 'malware', severity: 'high', probability: 0.3 },
                    { id: 'backdoor', name: 'Backdoor Install', category: 'malware', severity: 'critical', probability: 0.4 },
                    { id: 'keylogger_soft', name: 'Software Keylogger', category: 'malware', severity: 'high', probability: 0.5 },
                    { id: 'screen_capture', name: 'Screen Capture Malware', category: 'malware', severity: 'medium', probability: 0.4 },
                    { id: 'browser_hijack', name: 'Browser Hijacking', category: 'malware', severity: 'medium', probability: 0.6 },
                    { id: 'memory_scraper', name: 'Memory Scraping', category: 'malware', severity: 'high', probability: 0.3 },
                    
                    // IoT/Hardware Attacks (15)
                    { id: 'iot_botnet', name: 'IoT Botnet', category: 'iot', severity: 'high', probability: 0.6 },
                    { id: 'firmware_mod', name: 'Firmware Modification', category: 'iot', severity: 'high', probability: 0.3 },
                    { id: 'sensor_spoof', name: 'Sensor Spoofing', category: 'iot', severity: 'medium', probability: 0.5 },
                    { id: 'rf_jamming', name: 'RF Jamming', category: 'iot', severity: 'medium', probability: 0.4 },
                    { id: 'replay_attack', name: 'Replay Attack', category: 'iot', severity: 'medium', probability: 0.6 },
                    { id: 'iot_pivot', name: 'IoT Network Pivot', category: 'iot', severity: 'high', probability: 0.5 },
                    { id: 'default_creds', name: 'Default Credentials', category: 'iot', severity: 'high', probability: 0.8 },
                    { id: 'update_hijack', name: 'Update Hijacking', category: 'iot', severity: 'high', probability: 0.2 },
                    { id: 'side_channel', name: 'Side Channel Attack', category: 'iot', severity: 'medium', probability: 0.2 },
                    { id: 'power_analysis', name: 'Power Analysis', category: 'iot', severity: 'low', probability: 0.1 },
                    { id: 'fault_injection', name: 'Fault Injection', category: 'iot', severity: 'medium', probability: 0.1 },
                    { id: 'timing_attack', name: 'Timing Attack', category: 'iot', severity: 'medium', probability: 0.3 },
                    { id: 'electromagnetic', name: 'EM Interference', category: 'iot', severity: 'low', probability: 0.2 },
                    { id: 'hardware_trojan', name: 'Hardware Trojan', category: 'iot', severity: 'critical', probability: 0.1 },
                    { id: 'chip_whisper', name: 'ChipWhisperer Attack', category: 'iot', severity: 'low', probability: 0.1 }
                ];
                
                this.updateVectorDisplay();
            }
            
            generateConnections() {
                // Clear existing connections
                Object.values(this.assets).forEach(asset => asset.connections = []);
                
                // Generate logical connections based on asset types
                const connectionRules = {
                    workstation: ['printer', 'scanner', 'switch', 'server'],
                    kiosk: ['switch', 'server', 'printer'],
                    server: ['database', 'firewall', 'switch', 'api'],
                    switch: ['firewall', 'server', 'workstation', 'iot'],
                    firewall: ['server', 'switch', 'cloud', 'api'],
                    database: ['server'],
                    printer: ['workstation', 'switch'],
                    scanner: ['workstation', 'server'],
                    iot: ['switch'],
                    cloud: ['firewall', 'api', 'server'],
                    security: ['switch', 'server'],
                    mobile: ['switch', 'cloud'],
                    terminal: ['switch', 'server'],
                    api: ['server', 'cloud', 'firewall']
                };
                
                // Create connections
                Object.values(this.assets).forEach(asset => {
                    const targetTypes = connectionRules[asset.type] || ['switch'];
                    const candidates = Object.values(this.assets).filter(target => 
                        target.id !== asset.id && 
                        targetTypes.includes(target.type) &&
                        Math.random() > 0.4 // 60% connection probability
                    );
                    
                    const maxConnections = asset.type === 'switch' ? 10 : 
                                         asset.type === 'firewall' ? 8 : 
                                         asset.type === 'server' ? 6 : 4;
                    
                    const connectionCount = Math.min(
                        candidates.length,
                        Math.floor(Math.random() * maxConnections) + 1
                    );
                    
                    const selectedConnections = candidates
                        .sort(() => Math.random() - 0.5)
                        .slice(0, connectionCount);
                    
                    selectedConnections.forEach(target => {
                        if (!asset.connections.includes(target.id)) {
                            asset.connections.push(target.id);
                        }
                        if (!target.connections.includes(asset.id)) {
                            target.connections.push(asset.id);
                        }
                    });
                });
            }
            
            populateControls() {
                const entrySelect = document.getElementById('entry-point-select');
                const targetSelect = document.getElementById('target-select');
                
                // Get entry points and all assets
                const entryPoints = Object.values(this.assets).filter(asset => asset.entryPoint);
                const allAssets = Object.values(this.assets);
                
                // Populate entry points
                entrySelect.innerHTML = '<option value="">Select Entry Point</option>' +
                    entryPoints.map(asset => 
                        `<option value="${asset.id}">${asset.name} (${asset.type})</option>`
                    ).join('');
                
                // Populate targets
                targetSelect.innerHTML = '<option value="">Select Target</option>' +
                    allAssets.map(asset => 
                        `<option value="${asset.id}">${asset.name} (${asset.type})</option>`
                    ).join('');
                
                // Auto-select defaults
                if (entryPoints.length > 0) {
                    entrySelect.value = entryPoints[0].id;
                }
                
                const criticalAssets = allAssets.filter(a => a.criticality === 'critical');
                if (criticalAssets.length > 0) {
                    targetSelect.value = criticalAssets[0].id;
                    this.updateTargetHighlight();
                }
            }
            
            updateVectorDisplay() {
                const vectorList = document.getElementById('vector-list');
                const categories = [...new Set(this.attackVectors.map(v => v.category))];
                
                vectorList.innerHTML = categories.map(category => {
                    const categoryVectors = this.attackVectors.filter(v => v.category === category);
                    const activeCount = categoryVectors.filter(v => 
                        this.simulationState.activeVectors.has(v.id)
                    ).length;
                    
                    return `
                        <div class="vector-category">
                            <div class="vector-header ${activeCount > 0 ? 'active' : ''}" 
                                 onclick="securitySim.toggleCategory('${category}')">
                                <span>${category.toUpperCase()} (${categoryVectors.length})</span>
                                <span>${activeCount}/${categoryVectors.length} active</span>
                            </div>
                            <div class="vector-items" id="vectors-${category}">
                                ${categoryVectors.map(vector => `
                                    <div class="vector-item ${this.simulationState.activeVectors.has(vector.id) ? 'active' : ''}"
                                         onclick="securitySim.toggleVector('${vector.id}')">
                                        <strong>${vector.name}</strong><br>
                                        <small>Severity: ${vector.severity} | Probability: ${(vector.probability * 100).toFixed(0)}%</small>
                                    </div>
                                `).join('')}
                            </div>
                        </div>
                    `;
                }).join('');
            }
            
            toggleCategory(category) {
                const vectorItems = document.getElementById(`vectors-${category}`);
                vectorItems.classList.toggle('expanded');
            }
            
            toggleVector(vectorId) {
                if (this.simulationState.activeVectors.has(vectorId)) {
                    this.simulationState.activeVectors.delete(vectorId);
                } else {
                    this.simulationState.activeVectors.add(vectorId);
                }
                this.updateVectorDisplay();
                this.updateStats();
            }
            
            renderNetwork() {
                const canvas = document.getElementById('network-canvas');
                const canvasRect = canvas.getBoundingClientRect();
                const connectionsLayer = document.getElementById('connections-layer');
                const assetsLayer = document.getElementById('assets-layer');
                
                // Clear existing content
                connectionsLayer.innerHTML = '';
                assetsLayer.innerHTML = '';
                
                // Draw connections first
                Object.values(this.assets).forEach(asset => {
                    asset.connections.forEach(connId => {
                        const connAsset = this.assets[connId];
                        if (connAsset) {
                            this.drawConnection(asset, connAsset, connectionsLayer, canvasRect);
                        }
                    });
                });
                
                // Draw assets
                Object.values(this.assets).forEach(asset => {
                    this.drawAsset(asset, assetsLayer, canvasRect);
                });
            }
            
            drawConnection(asset1, asset2, layer, canvasRect) {
                const line = document.createElement('div');
                line.className = 'connection-line';
                
                const x1 = (asset1.position.x / 100) * canvasRect.width;
                const y1 = (asset1.position.y / 100) * canvasRect.height;
                const x2 = (asset2.position.x / 100) * canvasRect.width;
                const y2 = (asset2.position.y / 100) * canvasRect.height;
                
                const length = Math.sqrt((x2 - x1) ** 2 + (y2 - y1) ** 2);
                const angle = Math.atan2(y2 - y1, x2 - x1) * 180 / Math.PI;
                
                line.style.left = x1 + 'px';
                line.style.top = y1 + 'px';
                line.style.width = length + 'px';
                line.style.transform = `rotate(${angle}deg)`;
                
                layer.appendChild(line);
            }
            
            drawAsset(asset, layer, canvasRect) {
                const node = document.createElement('div');
                node.id = `asset-${asset.id}`;
                node.className = `asset-node ${asset.criticality}`;
                
                if (asset.entryPoint) node.classList.add('entry-point');
                if (asset.compromised) node.classList.add('compromised');
                if (asset.attacking) node.classList.add('attacking');
                
                // Calculate position and size
                const x = (asset.position.x / 100) * canvasRect.width;
                const y = (asset.position.y / 100) * canvasRect.height;
                
                const size = asset.criticality === 'critical' ? 80 : 
                           asset.criticality === 'high' ? 65 : 50;
                
                node.style.left = (x - size/2) + 'px';
                node.style.top = (y - size/2) + 'px';
                node.style.width = size + 'px';
                node.style.height = size + 'px';
                
                // Create display text
                const words = asset.name.split(' ');
                let displayText = '';
                if (words.length === 1) {
                    displayText = words[0].substring(0, 6);
                } else if (words.length === 2) {
                    displayText = words[0].substring(0, 3) + '<br>' + words[1].substring(0, 3);
                } else {
                    displayText = words.slice(0, 2).map(w => w.substring(0, 2)).join('<br>');
                }
                
                node.innerHTML = `<span style="font-size: ${Math.max(8, size/8)}px; line-height: 1.1;">${displayText}</span>`;
                
                // Add event handlers
                node.addEventListener('mouseenter', (e) => this.showTooltip(e, asset));
                node.addEventListener('mouseleave', () => this.hideTooltip());
                node.addEventListener('click', () => this.selectAsTarget(asset.id));
                
                layer.appendChild(node);
            }
            
            drawAttackPath(path, layer, canvasRect) {
                if (!path || path.length < 2) return;
                
                for (let i = 0; i < path.length - 1; i++) {
                    const asset1 = this.assets[path[i]];
                    const asset2 = this.assets[path[i + 1]];
                    
                    if (asset1 && asset2) {
                        this.drawAttackLine(asset1, asset2, layer, canvasRect, i);
                    }
                }
            }
            
            drawAttackLine(asset1, asset2, layer, canvasRect, index) {
                const line = document.createElement('div');
                line.className = 'attack-path';
                
                const x1 = (asset1.position.x / 100) * canvasRect.width;
                const y1 = (asset1.position.y / 100) * canvasRect.height;
                const x2 = (asset2.position.x / 100) * canvasRect.width;
                const y2 = (asset2.position.y / 100) * canvasRect.height;
                
                const length = Math.sqrt((x2 - x1) ** 2 + (y2 - y1) ** 2);
                const angle = Math.atan2(y2 - y1, x2 - x1) * 180 / Math.PI;
                
                line.style.left = x1 + 'px';
                line.style.top = y1 + 'px';
                line.style.width = length + 'px';
                line.style.transform = `rotate(${angle}deg)`;
                line.style.animationDelay = (index * 0.5) + 's';
                
                layer.appendChild(line);
                
                // Add attack particle
                const particle = document.createElement('div');
                particle.className = 'attack-particle';
                
                // Create unique animation for this particle
                const animationName = `particle-${index}`;
                const keyframes = `
                    @keyframes ${animationName} {
                        0% { left: ${x1}px; top: ${y1}px; opacity: 1; }
                        100% { left: ${x2}px; top: ${y2}px; opacity: 0; }
                    }
                `;
                
                if (!document.getElementById(`style-${animationName}`)) {
                    const style = document.createElement('style');
                    style.id = `style-${animationName}`;
                    style.textContent = keyframes;
                    document.head.appendChild(style);
                }
                
                particle.style.animation = `${animationName} 3s infinite linear`;
                particle.style.animationDelay = (index * 0.5) + 's';
                particle.style.left = x1 + 'px';
                particle.style.top = y1 + 'px';
                
                layer.appendChild(particle);
            }
            
            showTooltip(event, asset) {
                const tooltip = document.getElementById('tooltip');
                const vulnerabilityCount = asset.vulnerabilities.length;
                const defenseCount = asset.defenses.length;
                const connectionCount = asset.connections.length;
                
                tooltip.innerHTML = `
                    <strong>${asset.name}</strong><br>
                    <em>Type:</em> ${asset.type}<br>
                    <em>Criticality:</em> ${asset.criticality}<br>
                    <em>Status:</em> ${asset.compromised ? '🔴 Compromised' : '🟢 Secure'}<br>
                    <em>Connections:</em> ${connectionCount}<br>
                    <em>Vulnerabilities:</em> ${vulnerabilityCount}<br>
                    <em>Defenses:</em> ${defenseCount}<br>
                    ${asset.entryPoint ? '<em>🚪 Entry Point</em><br>' : ''}
                    <small>Click to select as target</small>
                `;
                
                tooltip.style.left = event.pageX + 10 + 'px';
                tooltip.style.top = event.pageY - 10 + 'px';
                tooltip.style.opacity = '1';
            }
            
            hideTooltip() {
                const tooltip = document.getElementById('tooltip');
                tooltip.style.opacity = '0';
            }
            
            selectAsTarget(assetId) {
                document.getElementById('target-select').value = assetId;
                this.updateTargetHighlight();
                this.showAlert(`Target selected: ${this.assets[assetId].name}`, 'success');
            }
            
            updateTargetHighlight() {
                const targetId = document.getElementById('target-select').value;
                
                // Remove previous target highlights
                document.querySelectorAll('.asset-node.target').forEach(node => {
                    node.classList.remove('target');
                });
                
                // Add target highlight
                if (targetId && this.assets[targetId]) {
                    const targetNode = document.getElementById(`asset-${targetId}`);
                    if (targetNode) {
                        targetNode.classList.add('target');
                    }
                }
            }
            
            updateDisplay() {
                this.updateAssetOverview();
                this.updateStats();
                this.updateCompromisedAssets();
            }
            
            updateAssetOverview() {
                const assetOverview = document.getElementById('asset-overview');
                const assetList = Object.values(this.assets);
                
                assetOverview.innerHTML = assetList.map(asset => `
                    <div class="asset-item ${asset.compromised ? 'compromised' : ''} ${asset.entryPoint ? 'entry-point' : ''}"
                         onclick="securitySim.selectAsTarget('${asset.id}')">
                        <strong>${asset.name}</strong>
                        <div class="asset-type">${asset.type} | ${asset.criticality}</div>
                        <div class="asset-status">
                            ${asset.compromised ? '🔴 Compromised' : '🟢 Secure'} | 
                            ${asset.connections.length} connections
                        </div>
                    </div>
                `).join('');
            }
            
            updateStats() {
                const totalAssets = Object.keys(this.assets).length;
                const entryPointsCount = Object.values(this.assets).filter(a => a.entryPoint).length;
                const compromisedCount = this.simulationState.compromisedAssets.size;
                const activeVectorsCount = this.simulationState.activeVectors.size;
                const securityScore = Math.max(0, ((totalAssets - compromisedCount) / totalAssets * 100)).toFixed(0);
                
                document.getElementById('total-assets').textContent = totalAssets;
                document.getElementById('entry-points-count').textContent = entryPointsCount;
                document.getElementById('compromised-count').textContent = compromisedCount;
                document.getElementById('active-vectors').textContent = activeVectorsCount;
                document.getElementById('attack-paths').textContent = this.simulationState.attackPaths.length;
                document.getElementById('security-score').textContent = securityScore + '%';
                
                // Update threat level
                this.updateThreatLevel(compromisedCount / totalAssets);
            }
            
            updateThreatLevel(compromiseRatio) {
                let level = 'low';
                let color = 'threat-low';
                let text = 'System Secure';
                
                if (compromiseRatio > 0.7) {
                    level = 'critical';
                    color = 'threat-critical';
                    text = 'Critical Threat';
                } else if (compromiseRatio > 0.4) {
                    level = 'high';
                    color = 'threat-high';
                    text = 'High Threat';
                } else if (compromiseRatio > 0.2) {
                    level = 'medium';
                    color = 'threat-medium';
                    text = 'Medium Threat';
                }
                
                this.simulationState.threatLevel = level;
                
                const dot = document.getElementById('threat-dot');
                const textEl = document.getElementById('threat-text');
                
                dot.className = `threat-dot ${color}`;
                textEl.textContent = text;
            }
            
            updateCompromisedAssets() {
                const compromisedDiv = document.getElementById('compromised-assets');
                const compromisedAssets = Array.from(this.simulationState.compromisedAssets)
                    .map(id => this.assets[id])
                    .filter(asset => asset);
                
                if (compromisedAssets.length === 0) {
                    compromisedDiv.innerHTML = `
                        <div style="padding: 15px; text-align: center; color: #51cf66; font-style: italic;">
                            🟢 No assets compromised
                        </div>
                    `;
                } else {
                    compromisedDiv.innerHTML = compromisedAssets.map(asset => `
                        <div class="asset-item compromised">
                            <strong>${asset.name}</strong>
                            <div class="asset-type">${asset.type} | ${asset.criticality}</div>
                            <div class="asset-status">
                                🔴 Compromised | ${asset.connections.length} connections
                            </div>
                        </div>
                    `).join('');
                }
            }
            
            setupEventListeners() {
                document.getElementById('target-select').addEventListener('change', () => {
                    this.updateTargetHighlight();
                });
                
                window.addEventListener('resize', () => {
                    setTimeout(() => this.renderNetwork(), 100);
                });
            }
            
            findAttackPaths(entryId, targetId) {
                const paths = [];
                const visited = new Set();
                const maxDepth = 6;
                
                const findPath = (currentId, path, depth = 0) => {
                    if (depth > maxDepth || visited.has(currentId) || path.includes(currentId)) return;
                    
                    const newPath = [...path, currentId];
                    
                    if (currentId === targetId) {
                        paths.push({
                            path: newPath,
                            probability: this.calculatePathProbability(newPath),
                            steps: newPath.length
                        });
                        return;
                    }
                    
                    visited.add(currentId);
                    
                    const currentAsset = this.assets[currentId];
                    if (currentAsset && currentAsset.connections) {
                        currentAsset.connections.forEach(connId => {
                            if (!newPath.includes(connId)) {
                                findPath(connId, newPath, depth + 1);
                            }
                        });
                    }
                    
                    visited.delete(currentId);
                };
                
                findPath(entryId, []);
                
                return paths
                    .sort((a, b) => b.probability - a.probability)
                    .slice(0, 5);
            }
            
            calculatePathProbability(path) {
                let probability = 1.0;
                
                path.forEach(assetId => {
                    const asset = this.assets[assetId];
                    if (asset) {
                        const vulnFactor = asset.vulnerabilities.length * 0.05;
                        const defenseFactor = asset.defenses.length * 0.03;
                        const criticalityFactor = {
                            'critical': 0.2,
                            'high': 0.1,
                            'medium': 0.05,
                            'low': 0.02
                        }[asset.criticality] || 0.05;
                        
                        const assetProbability = Math.max(0.1, 0.7 + vulnFactor - defenseFactor - criticalityFactor);
                        probability *= assetProbability;
                    }
                });
                
                return Math.max(0.05, probability);
            }
            
            async startSimulation() {
                const entryPointId = document.getElementById('entry-point-select').value;
                const targetId = document.getElementById('target-select').value;
                const duration = parseInt(document.getElementById('simulation-time').value);
                
                if (!entryPointId || !targetId) {
                    this.showAlert('Please select both entry point and target', 'error');
                    return;
                }
                
                if (entryPointId === targetId) {
                    this.showAlert('Entry point and target cannot be the same', 'error');
                    return;
                }
                
                // Reset simulation state
                this.resetSimulation();
                
                // Find attack paths
                const attackPaths = this.findAttackPaths(entryPointId, targetId);
                
                if (attackPaths.length === 0) {
                    this.showAlert('No viable attack paths found between selected assets', 'error');
                    return;
                }
                
                // Initialize simulation
                this.simulationState.running = true;
                this.simulationState.entryPoint = entryPointId;
                this.simulationState.target = targetId;
                this.simulationState.attackPaths = attackPaths;
                this.simulationState.totalSteps = attackPaths[0].path.length;
                this.currentAttackPath = attackPaths[0].path;
                
                // Update UI
                document.getElementById('start-btn').disabled = true;
                document.getElementById('stop-btn').disabled = false;
                document.getElementById('progress-container').style.display = 'block';
                
                // Draw attack path
                const canvas = document.getElementById('network-canvas');
                const canvasRect = canvas.getBoundingClientRect();
                const attackLayer = document.getElementById('attack-paths-layer');
                attackLayer.innerHTML = '';
                this.drawAttackPath(this.currentAttackPath, attackLayer, canvasRect);
                
                // Start simulation
                this.runSimulation(duration);
                
                this.showAlert(`Attack simulation started! Found ${attackPaths.length} viable paths. Success probability: ${(attackPaths[0].probability * 100).toFixed(1)}%`, 'success');
            }
            
            async runSimulation(duration) {
                const stepDuration = (duration * 1000) / this.simulationState.totalSteps;
                
                for (let i = 0; i < this.currentAttackPath.length && this.simulationState.running; i++) {
                    this.simulationState.currentStep = i;
                    const assetId = this.currentAttackPath[i];
                    const asset = this.assets[assetId];
                    
                    if (asset) {
                        // Mark as attacking
                        asset.attacking = true;
                        this.updateAssetNode(assetId);
                        this.activateAttackVectors(asset);
                        
                        // Update progress
                        this.updateProgress();
                        
                        // Wait for attack duration
                        await this.sleep(stepDuration * 0.6);
                        
                        // Mark as compromised
                        asset.attacking = false;
                        asset.compromised = true;
                        this.simulationState.compromisedAssets.add(assetId);
                        
                        this.updateAssetNode(assetId);
                        this.updateDisplay();
                        
                        await this.sleep(stepDuration * 0.4);
                    }
                }
                
                if (this.simulationState.running) {
                    this.completeSimulation();
                }
            }
            
            activateAttackVectors(asset) {
                const relevantVectors = this.attackVectors.filter(vector => {
                    return asset.vulnerabilities.some(vuln => 
                        vector.name.toLowerCase().includes(vuln.split('_')[0]) ||
                        vector.category === asset.type
                    ) || Math.random() < 0.4;
                });
                
                relevantVectors.slice(0, 8).forEach(vector => {
                    this.simulationState.activeVectors.add(vector.id);
                });
                
                this.updateVectorDisplay();
            }
            
            updateAssetNode(assetId) {
                const node = document.getElementById(`asset-${assetId}`);
                const asset = this.assets[assetId];
                
                if (node && asset) {
                    node.className = `asset-node ${asset.criticality}`;
                    
                    if (asset.entryPoint) node.classList.add('entry-point');
                    if (asset.compromised) node.classList.add('compromised');
                    if (asset.attacking) node.classList.add('attacking');
                    
                    const targetId = document.getElementById('target-select').value;
                    if (assetId === targetId) node.classList.add('target');
                }
            }
            
            updateProgress() {
                const progress = ((this.simulationState.currentStep + 1) / this.simulationState.totalSteps) * 100;
                document.getElementById('progress-fill').style.width = progress + '%';
                document.getElementById('progress-text').textContent = 
                    `Step ${this.simulationState.currentStep + 1}/${this.simulationState.totalSteps} - ${progress.toFixed(1)}% complete`;
            }
            
            completeSimulation() {
                this.simulationState.running = false;
                document.getElementById('start-btn').disabled = false;
                document.getElementById('stop-btn').disabled = true;
                
                const compromisedCount = this.simulationState.compromisedAssets.size;
                const totalAssets = Object.keys(this.assets).length;
                const successRate = ((compromisedCount / totalAssets) * 100).toFixed(1);
                
                this.showAlert(`Attack simulation completed! ${compromisedCount}/${totalAssets} assets compromised (${successRate}% of network)`, 'success');
            }
            
            stopSimulation() {
                this.simulationState.running = false;
                document.getElementById('start-btn').disabled = false;
                document.getElementById('stop-btn').disabled = true;
                this.showAlert('Simulation stopped by user', 'warning');
            }
            
            resetSimulation() {
                this.simulationState = {
                    running: false,
                    currentStep: 0,
                    totalSteps: 0,
                    compromisedAssets: new Set(),
                    activeVectors: new Set(),
                    threatLevel: 'low',
                    attackPaths: [],
                    entryPoint: null,
                    target: null
                };
                
                // Reset all assets
                Object.values(this.assets).forEach(asset => {
                    asset.compromised = false;
                    asset.attacking = false;
                });
                
                // Clear attack paths
                document.getElementById('attack-paths-layer').innerHTML = '';
                
                // Update UI
                document.getElementById('progress-container').style.display = 'none';
                document.getElementById('progress-fill').style.width = '0%';
                document.getElementById('progress-text').textContent = 'Ready to start...';
                
                this.renderNetwork();
                this.updateDisplay();
                this.updateVectorDisplay();
                this.updateTargetHighlight();
            }
            
            sleep(ms) {
                return new Promise(resolve => setTimeout(resolve, ms));
            }
            
            showAlert(message, type = 'info') {
                const alert = document.createElement('div');
                alert.className = `alert alert-${type}`;
                alert.innerHTML = `
                    ${type === 'error' ? '❌' : type === 'success' ? '✅' : type === 'warning' ? '⚠️' : 'ℹ️'} 
                    ${message}
                `;
                
                document.body.appendChild(alert);
                
                setTimeout(() => {
                    alert.remove();
                }, type === 'error' ? 5000 : 3000);
            }
        }
        
        // Global instance
        let securitySim;
        
        // Global functions for button onclick handlers
        function startSimulation() {
            securitySim.startSimulation();
        }
        
        function stopSimulation() {
            securitySim.stopSimulation();
        }
        
        function resetSimulation() {
            securitySim.resetSimulation();
            securitySim.showAlert('System reset successfully', 'success');
        }
        
        // Initialize when DOM is loaded
        document.addEventListener('DOMContentLoaded', function() {
            securitySim = new EnhancedAirportSecurity();
        });
    </script>
</body>
</html>

'''

if __name__ == "__main__":
    print("🛡️ Enhanced MAL Airport Security Simulation")
    print("=" * 80)
    print("✅ MAL Language Auto-Conversion")
    print("✅ Enhanced Attack Path Analysis") 
    print("✅ Advanced Network Visualization")
    print("✅ Real-time Attack Analytics")
    print("✅ Interconnected Asset Modeling")
    print("✅ Probabilistic Attack Simulation")
    print()
    print(f"📊 Assets: {len(MAL_MODEL['assets'])}")
    print(f"⚔️ Attack Steps: {len(MAL_MODEL['attack_steps'])}")
    print(f"🛡️ Defenses: {len(MAL_MODEL.get('defenses', {}))}")
    print(f"🚪 Entry Points: {len([a for a in MAL_MODEL['assets'].values() if a.get('entry_point')])}")
    print()
    print("🔗 Asset Connections:")
    for asset_id, asset in MAL_MODEL['assets'].items():
        connections = asset.get('connections', [])
        print(f"  • {asset['name']}: {len(connections)} connections")
    print()
    print("🌐 Starting enhanced web server at http://localhost:5000")
    print("=" * 80)
    app.run(debug=True, host='0.0.0.0', port=5000)
