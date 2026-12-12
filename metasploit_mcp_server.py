#!/usr/bin/env python3
"""
Simplified Metasploit MCP Server
A clean, easy-to-use MCP server providing comprehensive Metasploit functionality.
"""

import asyncio
import json
import logging
import os
import sys
import time
from typing import Any, Dict, List, Optional

from mcp.server import Server, NotificationOptions
from mcp.server.models import InitializationOptions
from mcp.server.stdio import stdio_server
from mcp.types import (
    Resource,
    Tool,
    TextContent,
    ImageContent,
    EmbeddedResource,
)

# Metasploit imports
try:
    from pymetasploit3.msfrpc import MsfRpcClient, MsfRpcError
except ImportError:
    print("Error: pymetasploit3 not installed. Install with: pip install pymetasploit3")
    sys.exit(1)

# Configure logging to stderr instead of stdout to avoid JSON-RPC pollution
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    stream=sys.stderr  # This is the key fix!
)
logger = logging.getLogger("metasploit-mcp")

# Configuration
MSF_PASSWORD = os.environ.get('MSF_PASSWORD', 'yourpassword')
MSF_SERVER = os.environ.get('MSF_SERVER', '127.0.0.1')
MSF_PORT = int(os.environ.get('MSF_PORT', '55553'))
MSF_SSL = os.environ.get('MSF_SSL', 'false').lower() == 'true'

# Global client instance
msf_client: Optional[MsfRpcClient] = None

def get_msf_client() -> MsfRpcClient:
    """Get or create MSF RPC client"""
    global msf_client
    if msf_client is None:
        try:
            msf_client = MsfRpcClient(
                password=MSF_PASSWORD,
                server=MSF_SERVER,
                port=MSF_PORT,
                ssl=MSF_SSL
            )
            logger.info(f"Connected to Metasploit at {MSF_SERVER}:{MSF_PORT}")
        except Exception as e:
            logger.error(f"Failed to connect to Metasploit: {e}")
            raise
    return msf_client

# Initialize MCP server
server = Server("metasploit-mcp")

@server.list_tools()
async def handle_list_tools() -> List[Tool]:
    """List available Metasploit tools"""
    return [
        Tool(
            name="list_exploits",
            description="List available Metasploit exploits with optional search filter",
            inputSchema={
                "type": "object",
                "properties": {
                    "search": {
                        "type": "string",
                        "description": "Optional search term to filter exploits"
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum number of results (default: 50)",
                        "default": 50
                    }
                }
            }
        ),
        Tool(
            name="list_payloads",
            description="List available Metasploit payloads with optional filters",
            inputSchema={
                "type": "object",
                "properties": {
                    "platform": {
                        "type": "string",
                        "description": "Filter by platform (windows, linux, etc.)"
                    },
                    "arch": {
                        "type": "string", 
                        "description": "Filter by architecture (x86, x64, etc.)"
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum number of results (default: 50)",
                        "default": 50
                    }
                }
            }
        ),
        Tool(
            name="get_exploit_info",
            description="Get detailed information about a specific exploit",
            inputSchema={
                "type": "object",
                "properties": {
                    "exploit_name": {
                        "type": "string",
                        "description": "Name of the exploit (e.g., 'windows/smb/ms17_010_eternalblue')"
                    }
                },
                "required": ["exploit_name"]
            }
        ),
        Tool(
            name="run_exploit",
            description="Execute a Metasploit exploit module",
            inputSchema={
                "type": "object",
                "properties": {
                    "exploit_name": {
                        "type": "string",
                        "description": "Name of the exploit module"
                    },
                    "target": {
                        "type": "string",
                        "description": "Target host/IP address"
                    },
                    "payload": {
                        "type": "string",
                        "description": "Payload to use (e.g., 'windows/meterpreter/reverse_tcp')"
                    },
                    "lhost": {
                        "type": "string",
                        "description": "Local host for reverse connections"
                    },
                    "lport": {
                        "type": "integer",
                        "description": "Local port for reverse connections"
                    },
                    "options": {
                        "type": "object",
                        "description": "Additional exploit options"
                    }
                },
                "required": ["exploit_name", "target", "payload", "lhost", "lport"]
            }
        ),
        Tool(
            name="run_auxiliary",
            description="Execute a Metasploit auxiliary module (scanners, etc.)",
            inputSchema={
                "type": "object",
                "properties": {
                    "module_name": {
                        "type": "string",
                        "description": "Name of the auxiliary module"
                    },
                    "options": {
                        "type": "object",
                        "description": "Module options (e.g., RHOSTS, RPORT)"
                    }
                },
                "required": ["module_name", "options"]
            }
        ),
        Tool(
            name="list_sessions",
            description="List all active Metasploit sessions",
            inputSchema={
                "type": "object",
                "properties": {}
            }
        ),
        Tool(
            name="interact_session",
            description="Send commands to an active session",
            inputSchema={
                "type": "object",
                "properties": {
                    "session_id": {
                        "type": "integer",
                        "description": "ID of the session to interact with"
                    },
                    "command": {
                        "type": "string",
                        "description": "Command to execute in the session"
                    }
                },
                "required": ["session_id", "command"]
            }
        ),
        Tool(
            name="generate_payload",
            description="Generate a Metasploit payload (raw stager only: pymetasploit3 ignores the format parameter; use msfvenom for binary formats)",
            inputSchema={
                "type": "object",
                "properties": {
                    "payload_type": {
                        "type": "string",
                        "description": "Type of payload (e.g., 'windows/meterpreter/reverse_tcp')"
                    },
                    "format": {
                        "type": "string",
                        "description": "Output format (exe, raw, python, etc.)",
                        "default": "exe"
                    },
                    "lhost": {
                        "type": "string",
                        "description": "Local host for connections"
                    },
                    "lport": {
                        "type": "integer",
                        "description": "Local port for connections"
                    },
                    "options": {
                        "type": "object",
                        "description": "Additional payload options"
                    }
                },
                "required": ["payload_type", "lhost", "lport"]
            }
        ),
        Tool(
            name="start_handler",
            description="Start a payload handler (listener)",
            inputSchema={
                "type": "object",
                "properties": {
                    "payload_type": {
                        "type": "string",
                        "description": "Payload type to handle"
                    },
                    "lhost": {
                        "type": "string",
                        "description": "Local host to listen on"
                    },
                    "lport": {
                        "type": "integer",
                        "description": "Local port to listen on"
                    },
                    "options": {
                        "type": "object",
                        "description": "Additional handler options"
                    }
                },
                "required": ["payload_type", "lhost", "lport"]
            }
        ),
        Tool(
            name="list_jobs",
            description="List active Metasploit jobs",
            inputSchema={
                "type": "object",
                "properties": {}
            }
        ),
        Tool(
            name="stop_job",
            description="Stop a running job",
            inputSchema={
                "type": "object",
                "properties": {
                    "job_id": {
                        "type": "integer",
                        "description": "ID of the job to stop"
                    }
                },
                "required": ["job_id"]
            }
        ),
        Tool(
            name="get_module_options",
            description="Get detailed info and options for any Metasploit module (exploit, auxiliary, post, payload)",
            inputSchema={
                "type": "object",
                "properties": {
                    "module_type": {
                        "type": "string",
                        "enum": ["exploit", "auxiliary", "post", "payload"],
                        "description": "Type of the module"
                    },
                    "module_name": {
                        "type": "string",
                        "description": "Name of the module (e.g., 'scanner/smb/smb_version')"
                    }
                },
                "required": ["module_type", "module_name"]
            }
        ),
        Tool(
            name="check_exploit",
            description="Run the check function of an exploit module to see if the target is vulnerable, without exploiting it",
            inputSchema={
                "type": "object",
                "properties": {
                    "exploit_name": {
                        "type": "string",
                        "description": "Name of the exploit module"
                    },
                    "target": {
                        "type": "string",
                        "description": "Target host/IP address (RHOSTS)"
                    },
                    "options": {
                        "type": "object",
                        "description": "Additional exploit options"
                    }
                },
                "required": ["exploit_name", "target"]
            }
        ),
        Tool(
            name="list_workspaces",
            description="List all Metasploit database workspaces",
            inputSchema={"type": "object", "properties": {}}
        ),
        Tool(
            name="switch_workspace",
            description="Switch the active Metasploit database workspace",
            inputSchema={
                "type": "object",
                "properties": {
                    "workspace": {
                        "type": "string",
                        "description": "Name of the workspace to switch to (created if missing)"
                    }
                },
                "required": ["workspace"]
            }
        ),
        Tool(
            name="db_hosts",
            description="List hosts recorded in the Metasploit database for a workspace",
            inputSchema={
                "type": "object",
                "properties": {
                    "workspace": {"type": "string", "description": "Workspace name (default: default)"},
                    "limit": {"type": "integer", "description": "Max results (default: 50)"}
                }
            }
        ),
        Tool(
            name="db_services",
            description="List services recorded in the Metasploit database for a workspace",
            inputSchema={
                "type": "object",
                "properties": {
                    "workspace": {"type": "string", "description": "Workspace name (default: default)"},
                    "limit": {"type": "integer", "description": "Max results (default: 50)"}
                }
            }
        ),
        Tool(
            name="db_vulns",
            description="List vulnerabilities recorded in the Metasploit database for a workspace",
            inputSchema={
                "type": "object",
                "properties": {
                    "workspace": {"type": "string", "description": "Workspace name (default: default)"},
                    "limit": {"type": "integer", "description": "Max results (default: 50)"}
                }
            }
        ),
        Tool(
            name="db_notes",
            description="List notes recorded in the Metasploit database for a workspace",
            inputSchema={
                "type": "object",
                "properties": {
                    "workspace": {"type": "string", "description": "Workspace name (default: default)"},
                    "limit": {"type": "integer", "description": "Max results (default: 50)"}
                }
            }
        ),
        Tool(
            name="run_post_module",
            description="Run a post-exploitation module on a session",
            inputSchema={
                "type": "object",
                "properties": {
                    "module_name": {
                        "type": "string",
                        "description": "Name of the post module"
                    },
                    "session_id": {
                        "type": "integer",
                        "description": "Target session ID"
                    },
                    "options": {
                        "type": "object",
                        "description": "Additional module options"
                    }
                },
                "required": ["module_name", "session_id"]
            }
        ),
        Tool(
            name="session_read_journal",
            description="Read accumulated output of a session since last read (journal cursor). Set from_start=true to re-read everything",
            inputSchema={
                "type": "object",
                "properties": {
                    "session_id": {"type": "integer", "description": "Target session ID"},
                    "from_start": {"type": "boolean", "description": "Read from the beginning (default: from last read)"}
                },
                "required": ["session_id"]
            }
        ),
        Tool(
            name="session_clear_journal",
            description="Clear the journal (ring buffer) of a session and reset the read cursor",
            inputSchema={
                "type": "object",
                "properties": {
                    "session_id": {"type": "integer", "description": "Target session ID"}
                },
                "required": ["session_id"]
            }
        ),
        Tool(
            name="session_upload",
            description="Upload a file from the ExchangeZone (share/files/) to the target machine via a Meterpreter session",
            inputSchema={
                "type": "object",
                "properties": {
                    "session_id": {"type": "integer", "description": "Target Meterpreter session ID"},
                    "local_name": {"type": "string", "description": "File name in the ExchangeZone files/ directory"},
                    "remote_path": {"type": "string", "description": "Destination path on the target machine"}
                },
                "required": ["session_id", "local_name", "remote_path"]
            }
        ),
        Tool(
            name="session_download",
            description="Download a file from the target machine into the ExchangeZone (share/files/) via a Meterpreter session",
            inputSchema={
                "type": "object",
                "properties": {
                    "session_id": {"type": "integer", "description": "Target Meterpreter session ID"},
                    "remote_path": {"type": "string", "description": "Path of the file on the target machine"},
                    "local_name": {"type": "string", "description": "Name to save as in the ExchangeZone files/ directory"}
                },
                "required": ["session_id", "remote_path", "local_name"]
            }
        ),
        Tool(
            name="session_screenshot",
            description="Take a screenshot of the target machine via a Meterpreter session; saved into the ExchangeZone files/ directory",
            inputSchema={
                "type": "object",
                "properties": {
                    "session_id": {"type": "integer", "description": "Target Meterpreter session ID"}
                },
                "required": ["session_id"]
            }
        ),
        Tool(
            name="generate_report",
            description="Generate a Markdown report of a workspace (hosts, services, vulns, notes, loots) into the ExchangeZone share/reports/ directory. Read-only on the database",
            inputSchema={
                "type": "object",
                "properties": {
                    "workspace": {"type": "string", "description": "Workspace name (default: default)"}
                }
            }
        )
    ]

@server.call_tool()
async def handle_call_tool(name: str, arguments: Dict[str, Any]) -> List[TextContent]:
    """Handle tool execution with timeout"""
    try:
        # Add timeout to prevent hanging
        timeout = 30  # 30 second timeout
        
        client = get_msf_client()
        
        if name == "list_exploits":
            result = await asyncio.wait_for(list_exploits(client, arguments), timeout=timeout)
        elif name == "list_payloads":
            result = await asyncio.wait_for(list_payloads(client, arguments), timeout=timeout)
        elif name == "get_exploit_info":
            result = await asyncio.wait_for(get_exploit_info(client, arguments), timeout=timeout)
        elif name == "run_exploit":
            result = await asyncio.wait_for(run_exploit(client, arguments), timeout=timeout)
        elif name == "run_auxiliary":
            result = await asyncio.wait_for(run_auxiliary(client, arguments), timeout=timeout)
        elif name == "list_sessions":
            result = await asyncio.wait_for(list_sessions(client, arguments), timeout=timeout)
        elif name == "interact_session":
            result = await asyncio.wait_for(interact_session(client, arguments), timeout=timeout)
        elif name == "generate_payload":
            result = await asyncio.wait_for(generate_payload(client, arguments), timeout=timeout)
        elif name == "start_handler":
            result = await asyncio.wait_for(start_handler(client, arguments), timeout=timeout)
        elif name == "list_jobs":
            result = await asyncio.wait_for(list_jobs(client, arguments), timeout=timeout)
        elif name == "stop_job":
            result = await asyncio.wait_for(stop_job(client, arguments), timeout=timeout)
        elif name == "run_post_module":
            result = await asyncio.wait_for(run_post_module(client, arguments), timeout=timeout)
        elif name == "get_module_options":
            result = await asyncio.wait_for(get_module_options(client, arguments), timeout=timeout)
        elif name == "check_exploit":
            result = await asyncio.wait_for(check_exploit(client, arguments), timeout=timeout)
        elif name == "list_workspaces":
            result = await asyncio.wait_for(list_workspaces(client, arguments), timeout=timeout)
        elif name == "switch_workspace":
            result = await asyncio.wait_for(switch_workspace(client, arguments), timeout=timeout)
        elif name == "db_hosts":
            result = await asyncio.wait_for(db_hosts(client, arguments), timeout=timeout)
        elif name == "db_services":
            result = await asyncio.wait_for(db_services(client, arguments), timeout=timeout)
        elif name == "db_vulns":
            result = await asyncio.wait_for(db_vulns(client, arguments), timeout=timeout)
        elif name == "db_notes":
            result = await asyncio.wait_for(db_notes(client, arguments), timeout=timeout)
        elif name == "session_read_journal":
            result = await asyncio.wait_for(session_read_journal(client, arguments), timeout=timeout)
        elif name == "session_clear_journal":
            result = await asyncio.wait_for(session_clear_journal(client, arguments), timeout=timeout)
        elif name == "session_upload":
            result = await asyncio.wait_for(session_upload(client, arguments), timeout=timeout)
        elif name == "session_download":
            result = await asyncio.wait_for(session_download(client, arguments), timeout=timeout)
        elif name == "session_screenshot":
            result = await asyncio.wait_for(session_screenshot(client, arguments), timeout=timeout)
        elif name == "generate_report":
            result = await asyncio.wait_for(generate_report(client, arguments), timeout=timeout)
        else:
            result = [TextContent(type="text", text=f"Unknown tool: {name}")]
            
        return result
            
    except asyncio.TimeoutError:
        logger.error(f"Tool {name} timed out after {timeout} seconds")
        return [TextContent(type="text", text=f"Error: Tool {name} timed out after {timeout} seconds")]
    except Exception as e:
        logger.error(f"Error executing tool {name}: {e}")
        return [TextContent(type="text", text=f"Error: {str(e)}")]

# Tool implementations
async def list_exploits(client: MsfRpcClient, args: Dict[str, Any]) -> List[TextContent]:
    """List available exploits"""
    search_term = args.get("search", "")
    limit = args.get("limit", 50)
    
    try:
        # Run synchronous Metasploit operation in thread pool
        def _get_exploits():
            exploits = client.modules.exploits
            if search_term:
                exploits = [e for e in exploits if search_term.lower() in e.lower()]
            return exploits[:limit]
        
        exploits = await asyncio.to_thread(_get_exploits)
        
        result = {
            "total_found": len(exploits),
            "exploits": exploits,
            "search_term": search_term if search_term else "none"
        }
        
        return [TextContent(type="text", text=json.dumps(result, indent=2))]
        
    except Exception as e:
        return [TextContent(type="text", text=f"Error listing exploits: {e}")]

async def list_payloads(client: MsfRpcClient, args: Dict[str, Any]) -> List[TextContent]:
    """List available payloads"""
    platform = args.get("platform", "")
    arch = args.get("arch", "")
    limit = args.get("limit", 50)
    
    try:
        # Run synchronous Metasploit operation in thread pool
        def _get_payloads():
            payloads = client.modules.payloads
            
            if platform:
                payloads = [p for p in payloads if platform.lower() in p.lower()]
            if arch:
                payloads = [p for p in payloads if arch.lower() in p.lower()]
                
            return payloads[:limit]
        
        payloads = await asyncio.to_thread(_get_payloads)
        
        result = {
            "total_found": len(payloads),
            "payloads": payloads,
            "filters": {"platform": platform, "arch": arch}
        }
        
        return [TextContent(type="text", text=json.dumps(result, indent=2))]
        
    except Exception as e:
        return [TextContent(type="text", text=f"Error listing payloads: {e}")]

async def get_exploit_info(client: MsfRpcClient, args: Dict[str, Any]) -> List[TextContent]:
    """Get detailed exploit information"""
    exploit_name = args["exploit_name"]
    
    try:
        # Run synchronous Metasploit operation in thread pool
        def _get_exploit_info():
            # Get exploit module
            exploit = client.modules.use('exploit', exploit_name)
            
            # Get module info
            info = {
                "name": exploit_name,
                "description": getattr(exploit, 'description', 'No description available'),
                "targets": getattr(exploit, 'targets', []),
                "options": {},
                "payloads": getattr(exploit, 'payloads', [])
            }
            
            # Get options
            try:
                options = exploit.options
                for opt_name, opt_info in options.items():
                    info["options"][opt_name] = {
                        "required": opt_info.get('required', False),
                        "default": opt_info.get('default', ''),
                        "description": opt_info.get('desc', '')
                    }
            except:
                pass
                
            return info
        
        info = await asyncio.to_thread(_get_exploit_info)
        return [TextContent(type="text", text=json.dumps(info, indent=2))]
        
    except Exception as e:
        return [TextContent(type="text", text=f"Error getting exploit info: {e}")]


def _fix_payload_options(payload) -> None:
    """Scalarise les options de payload non scalaires (découvert en test réel).

    msfrpcd 6.5.13 rejette les valeurs non scalaires (_validate_options!),
    mais pymetasploit3 expose AutoLoadExtensions comme liste ['stdapi'].
    Sans ce correctif : « Invalid module option value for AutoLoadExtensions ».
    """
    if 'AutoLoadExtensions' in payload.options:
        current = payload.runoptions.get('AutoLoadExtensions')
        if isinstance(current, (list, tuple)):
            payload['AutoLoadExtensions'] = ','.join(str(x) for x in current)

async def run_exploit(client: MsfRpcClient, args: Dict[str, Any]) -> List[TextContent]:
    """Execute an exploit"""
    exploit_name = args["exploit_name"]
    target = args["target"]
    payload_name = args["payload"]
    lhost = args["lhost"]
    lport = args["lport"]
    options = args.get("options", {})
    
    try:
        # Run synchronous Metasploit operation in thread pool
        def _execute_exploit():
            # Get exploit module
            exploit = client.modules.use('exploit', exploit_name)
            
            # Set basic options, only those the module actually supports
            if 'RHOSTS' in exploit.options and exploit_name != "multi/handler":
                exploit['RHOSTS'] = target
            if 'LHOST' in exploit.options:
                exploit['LHOST'] = lhost
            if 'LPORT' in exploit.options:
                exploit['LPORT'] = lport

            # Set additional options
            for key, value in options.items():
                _set_option(exploit, key, value)

            # Validate required options before executing
            provided = set(options.keys())
            if 'RHOSTS' in exploit.options and target:
                provided.add('RHOSTS')
            missing = [opt for opt in _required_options(exploit)
                       if opt not in provided and opt not in ('LHOST', 'LPORT')]
            if missing:
                raise ValueError(f"Missing required options: {', '.join(missing)}. Use get_module_options for details.")

            # Set payload
            payload = client.modules.use('payload', payload_name)
            _fix_payload_options(payload)
            payload['LHOST'] = lhost
            payload['LPORT'] = lport
            
            # Execute exploit
            job_id = exploit.execute(payload=payload)
            return job_id
        
        # Execute in thread pool
        job_id = await asyncio.to_thread(_execute_exploit)
        
        # Simple result without session checking (which was causing the hang)
        result = {
            "status": "success",
            "job_id": job_id,
            "exploit": exploit_name,
            "target": target,
            "payload": payload_name,
            "note": "Check sessions separately using list_sessions"
        }
        
        return [TextContent(type="text", text=json.dumps(result, indent=2))]
        
    except Exception as e:
        return [TextContent(type="text", text=f"Error running exploit: {e}")]

async def run_auxiliary(client: MsfRpcClient, args: Dict[str, Any]) -> List[TextContent]:
    """Run auxiliary module"""
    module_name = args["module_name"]
    options = args["options"]
    
    try:
        # Run synchronous Metasploit operation in thread pool
        def _execute_auxiliary():
            # Get auxiliary module
            aux = client.modules.use('auxiliary', module_name)
            
            # Set options
            for key, value in options.items():
                _set_option(aux, key, value)
                
            # Execute module
            job_id = aux.execute()
            return job_id
        
        job_id = await asyncio.to_thread(_execute_auxiliary)
        
        result = {
            "status": "success",
            "job_id": job_id,
            "module": module_name,
            "options": options
        }
        
        return [TextContent(type="text", text=json.dumps(result, indent=2))]
        
    except Exception as e:
        return [TextContent(type="text", text=f"Error running auxiliary module: {e}")]

async def list_sessions(client: MsfRpcClient, args: Dict[str, Any]) -> List[TextContent]:
    """List active sessions"""
    try:
        # Run synchronous operation in thread pool
        def _get_sessions():
            return client.sessions.list
        
        sessions = await asyncio.to_thread(_get_sessions)
        
        result = {
            "active_sessions": len(sessions),
            "sessions": sessions
        }
        
        return [TextContent(type="text", text=json.dumps(result, indent=2))]
        
    except Exception as e:
        return [TextContent(type="text", text=f"Error listing sessions: {e}")]

async def interact_session(client: MsfRpcClient, args: Dict[str, Any]) -> List[TextContent]:
    """Interact with a session"""
    session_id = str(args["session_id"])
    command = args["command"]
    
    try:
        # Get session
        session = client.sessions.session(session_id)
        
        # Execute command
        session.write(command)
        
        # Wait for output
        await asyncio.sleep(2)
        
        # Read output
        output = session.read()
        _journal_append(session_id, f"> {command}\n{output}")
        
        result = {
            "session_id": session_id,
            "command": command,
            "output": output
        }
        
        return [TextContent(type="text", text=json.dumps(result, indent=2))]
        
    except Exception as e:
        return [TextContent(type="text", text=f"Error interacting with session: {e}")]

async def generate_payload(client: MsfRpcClient, args: Dict[str, Any]) -> List[TextContent]:
    """Generate a payload"""
    payload_type = args["payload_type"]
    format_type = args.get("format", "exe")
    lhost = args["lhost"]
    lport = args["lport"]
    options = args.get("options", {})
    
    try:
        # Run synchronous Metasploit operation in thread pool
        def _generate_payload():
            # Get payload module
            payload = client.modules.use('payload', payload_type)
            _fix_payload_options(payload)
            
            # Set options
            payload['LHOST'] = lhost
            payload['LPORT'] = lport
            
            for key, value in options.items():
                _set_option(payload, key, value)
                
            # Generate payload
            payload_data = payload.payload_generate(fmt=format_type)
            return payload_data
        
        payload_data = await asyncio.to_thread(_generate_payload)
        
        # Save to file
        import base64
        import os
        filename = f"payload_{int(time.time())}.{format_type}"
        filepath = os.path.join("/tmp", filename)
        
        with open(filepath, "wb") as f:
            if isinstance(payload_data, str):
                f.write(payload_data.encode())
            else:
                f.write(payload_data)
        
        result = {
            "status": "success",
            "payload_type": payload_type,
            "format": format_type,
            "size": len(payload_data),
            "saved_to": filepath
        }
        
        return [TextContent(type="text", text=json.dumps(result, indent=2))]
        
    except Exception as e:
        return [TextContent(type="text", text=f"Error generating payload: {e}")]

async def start_handler(client: MsfRpcClient, args: Dict[str, Any]) -> List[TextContent]:
    """Start a payload handler"""
    payload_type = args["payload_type"]
    lhost = args["lhost"]
    lport = args["lport"]
    options = args.get("options", {})
    
    try:
        # Run synchronous Metasploit operation in thread pool
        def _start_handler():
            # Use multi/handler exploit
            handler = client.modules.use('exploit', 'multi/handler')
            
            # Set payload
            payload = client.modules.use('payload', payload_type)
            _fix_payload_options(payload)
            payload['LHOST'] = lhost
            payload['LPORT'] = lport
            
            # Set handler options
            for key, value in options.items():
                _set_option(handler, key, value)
                
            # Start handler
            job_id = handler.execute(payload=payload)
            return job_id
        
        job_id = await asyncio.to_thread(_start_handler)
        
        result = {
            "status": "success",
            "job_id": job_id,
            "payload_type": payload_type,
            "lhost": lhost,
            "lport": lport
        }
        
        return [TextContent(type="text", text=json.dumps(result, indent=2))]
        
    except Exception as e:
        return [TextContent(type="text", text=f"Error starting handler: {e}")]

async def list_jobs(client: MsfRpcClient, args: Dict[str, Any]) -> List[TextContent]:
    """List active jobs"""
    try:
        # Run synchronous operation in thread pool
        def _get_jobs():
            return client.jobs.list
        
        jobs = await asyncio.to_thread(_get_jobs)
        
        result = {
            "active_jobs": len(jobs),
            "jobs": jobs
        }
        
        return [TextContent(type="text", text=json.dumps(result, indent=2))]
        
    except Exception as e:
        return [TextContent(type="text", text=f"Error listing jobs: {e}")]

async def stop_job(client: MsfRpcClient, args: Dict[str, Any]) -> List[TextContent]:
    """Stop a job"""
    job_id = str(args["job_id"])
    
    try:
        result = client.jobs.stop(job_id)
        
        response = {
            "status": "success",
            "job_id": job_id,
            "result": result
        }
        
        return [TextContent(type="text", text=json.dumps(response, indent=2))]
        
    except Exception as e:
        return [TextContent(type="text", text=f"Error stopping job: {e}")]

async def run_post_module(client: MsfRpcClient, args: Dict[str, Any]) -> List[TextContent]:
    """Run post-exploitation module"""
    module_name = args["module_name"]
    session_id = args["session_id"]
    options = args.get("options", {})
    
    try:
        # Get post module
        post = client.modules.use('post', module_name)
        
        # Set session
        post['SESSION'] = session_id
        
        # Set additional options
        for key, value in options.items():
            _set_option(post, key, value)
            
        # Execute module
        job_id = post.execute()
        
        result = {
            "status": "success",
            "job_id": job_id,
            "module": module_name,
            "session_id": session_id
        }
        
        return [TextContent(type="text", text=json.dumps(result, indent=2))]
        
    except Exception as e:
        return [TextContent(type="text", text=f"Error running post module: {e}")]

def _option_details(module) -> Dict[str, Dict[str, Any]]:
    """Return {option_name: info_dict} for a module"""
    details = {}
    try:
        for opt_name in module.options:
            try:
                details[opt_name] = module.optioninfo(opt_name)
            except Exception:
                continue
    except Exception:
        pass
    return details

def _required_options(module) -> List[str]:
    """Return the list of required option names (without default) for a module"""
    return [name for name, info in _option_details(module).items()
            if info.get('required', False) and info.get('default', '') in ('', None)]

def _set_option(module, key: str, value: Any) -> None:
    """Set a module option, coercing boolean-like strings as needed by the RPC API"""
    if isinstance(value, str) and value.strip().lower() in ('true', 'false'):
        value = value.strip().lower() == 'true'
    module[key] = value

async def get_module_options(client: MsfRpcClient, args: Dict[str, Any]) -> List[TextContent]:
    """Get detailed info and options for any module type"""
    module_type = args["module_type"]
    module_name = args["module_name"]

    try:
        def _get_info():
            mod = client.modules.use(module_type, module_name)
            info = {
                "name": module_name,
                "type": module_type,
                "description": getattr(mod, 'description', 'No description available'),
                "options": {},
                "required_options": _required_options(mod)
            }
            for opt_name, opt_info in _option_details(mod).items():
                info["options"][opt_name] = {
                    "required": opt_info.get('required', False),
                    "default": opt_info.get('default', ''),
                    "description": opt_info.get('desc', ''),
                    "type": opt_info.get('type', '')
                }
            if module_type == 'exploit':
                info["targets"] = getattr(mod, 'targets', [])
                info["payloads"] = getattr(mod, 'payloads', [])
            return info

        info = await asyncio.to_thread(_get_info)
        return [TextContent(type="text", text=json.dumps(info, indent=2))]

    except Exception as e:
        return [TextContent(type="text", text=f"Error getting module options: {e}")]

async def check_exploit(client: MsfRpcClient, args: Dict[str, Any]) -> List[TextContent]:
    """Run module check without exploiting"""
    exploit_name = args["exploit_name"]
    target = args["target"]
    options = args.get("options", {})

    try:
        def _check():
            exploit = client.modules.use('exploit', exploit_name)
            if 'RHOSTS' in exploit.options:
                exploit['RHOSTS'] = target
            for key, value in options.items():
                _set_option(exploit, key, value)
            runopts = dict(getattr(exploit, '_runopts', {}))
            return client.call('module.check', ['exploit', exploit_name, runopts])

        result = await asyncio.to_thread(_check)

        # Normalize RPC check result
        if isinstance(result, dict):
            message = result.get('message', result)
            code = result.get('code', '')
        else:
            message = result
            code = ''
        return [TextContent(type="text", text=json.dumps({
            "exploit": exploit_name,
            "target": target,
            "check_code": code,
            "result": message if not isinstance(message, (dict, list)) else json.dumps(message)
        }, indent=2))]

    except Exception as e:
        return [TextContent(type="text", text=f"Error checking exploit: {e} (note: not all exploits implement check)")]

async def list_workspaces(client: MsfRpcClient, args: Dict[str, Any]) -> List[TextContent]:
    """List all database workspaces"""
    try:
        def _list():
            return client.call('db.workspaces', [])
        workspaces = await asyncio.to_thread(_list)
        return [TextContent(type="text", text=json.dumps(workspaces, indent=2, default=str))]
    except Exception as e:
        return [TextContent(type="text", text=f"Error listing workspaces: {e} (is the Metasploit database initialized? run 'msfdb init')")]

async def switch_workspace(client: MsfRpcClient, args: Dict[str, Any]) -> List[TextContent]:
    """Switch active database workspace"""
    workspace = args["workspace"]
    try:
        def _switch():
            # Create the workspace if it does not exist, then activate it
            try:
                client.call('db.add_workspace', [workspace])
            except Exception:
                pass  # already exists
            return client.call('db.set_workspace', [workspace])
        result = await asyncio.to_thread(_switch)
        return [TextContent(type="text", text=json.dumps({
            "status": "success",
            "workspace": workspace,
            "result": result if not isinstance(result, (dict, list)) else json.dumps(result, default=str)
        }, indent=2))]
    except Exception as e:
        return [TextContent(type="text", text=f"Error switching workspace: {e}")]

async def _db_query(client: MsfRpcClient, method: str, args: Dict[str, Any]) -> List[TextContent]:
    workspace = args.get("workspace", "default")
    limit = args.get("limit", 50)
    try:
        def _query():
            return client.call(method, [{"workspace": workspace, "limit": limit, "offset": 0}])
        rows = await asyncio.to_thread(_query)
        return [TextContent(type="text", text=json.dumps(rows, indent=2, default=str))]
    except Exception as e:
        return [TextContent(type="text", text=f"Error querying {method}: {e} (is the Metasploit database initialized? run 'msfdb init')")]

async def db_hosts(client: MsfRpcClient, args: Dict[str, Any]) -> List[TextContent]:
    return await _db_query(client, 'db.hosts', args)

async def db_services(client: MsfRpcClient, args: Dict[str, Any]) -> List[TextContent]:
    return await _db_query(client, 'db.services', args)

async def db_vulns(client: MsfRpcClient, args: Dict[str, Any]) -> List[TextContent]:
    return await _db_query(client, 'db.vulns', args)

async def db_notes(client: MsfRpcClient, args: Dict[str, Any]) -> List[TextContent]:
    return await _db_query(client, 'db.notes', args)


# --------------------------------------------------------------------------
# v1.2.0 — ExchangeZone, SessionJournal, MeterpreterActions, Report
# Modélisation de référence : docs/03-specifications.md § 7 à 11 (VALIDÉ)
# --------------------------------------------------------------------------

from pathlib import Path as _Path

# ExchangeZone : racine ~ share/ du dépôt (INV-10 à 12)
EXCHANGE_ZONE_ROOT = _Path(__file__).resolve().parent / "share"
EXCHANGE_ZONE_FILES = EXCHANGE_ZONE_ROOT / "files"
EXCHANGE_ZONE_REPORTS = EXCHANGE_ZONE_ROOT / "reports"


def exchange_zone_init() -> None:
    """Crée l'arborescence de l'ExchangeZone si absente (§ 8.1)."""
    EXCHANGE_ZONE_FILES.mkdir(parents=True, exist_ok=True)
    EXCHANGE_ZONE_REPORTS.mkdir(parents=True, exist_ok=True)


def exchange_zone_resolve(subdir: _Path, name: str) -> _Path:
    """Résout un nom fourni par l'agent DANS un tiroir de l'ExchangeZone.

    Refus explicite (INV-10) : nom absolu, composant '..',
    ou lien symbolique qui s'échapperait de la zone.
    """
    if not name or _Path(name).is_absolute() or ".." in _Path(name).parts:
        raise ValueError(f"Refused path (ExchangeZone policy INV-10): {name!r}")
    resolved = (subdir / name).resolve()
    if resolved != subdir and subdir not in resolved.parents:
        raise ValueError(f"Refused path (ExchangeZone policy INV-10): {name!r}")
    return resolved


# SessionJournal (§ 8.2, patch § 12.1 VALIDÉ le 12/12/2026) :
# le ring natif msfrpcd est du code mort (6.5.13) — le journal vit en
# mémoire serveur, borné à JOURNAL_MAX_BYTES par session (troncation tête).
JOURNAL_MAX_BYTES = 1024 * 1024  # 1 Mo par session
session_journal_buffers: Dict[str, List[Dict[str, Any]]] = {}
session_journal_cursors: Dict[str, int] = {}


def _journal_append(session_id: str, data: str) -> None:
    """Ajoute une sortie au journal borné d'une session (INV-13/14)."""
    entries = session_journal_buffers.setdefault(session_id, [])
    seq = (entries[-1]["seq"] + 1) if entries else 0
    entries.append({"seq": seq, "data": str(data)})
    size = sum(len(e["data"]) for e in entries)
    while size > JOURNAL_MAX_BYTES and entries:
        size -= len(entries.pop(0)["data"])


def _get_meterpreter_session(client: MsfRpcClient, session_id: str):
    """Retourne la session si elle existe ET est de type meterpreter."""
    sessions = client.sessions.list
    if str(session_id) not in sessions:
        raise KeyError(f"Session {session_id} does not exist")
    if sessions[str(session_id)].get("type") != "meterpreter":
        raise ValueError(f"Session {session_id} is not a Meterpreter session")
    return client.sessions.session(str(session_id))


async def session_read_journal(client: MsfRpcClient, args: Dict[str, Any]) -> List[TextContent]:
    """Lit le journal d'une session depuis le curseur (INV-14).

    Journal mémoire borné (§ 12.1) : ne couvre que les commandes passées
    via ce serveur MCP.
    """
    session_id = str(args["session_id"])
    from_start = bool(args.get("from_start", False))
    try:
        def _read():
            sessions = client.sessions.list
            if session_id not in sessions:
                raise KeyError(f"Session {session_id} does not exist")
            # INV-13 : les journaux et curseurs de sessions mortes disparaissent
            for dead in [x for x in list(session_journal_buffers) + list(session_journal_cursors)
                         if x not in sessions]:
                session_journal_buffers.pop(dead, None)
                session_journal_cursors.pop(dead, None)
            entries = session_journal_buffers.get(session_id, [])
            start = 0 if (from_start or session_id not in session_journal_cursors) else session_journal_cursors[session_id]
            new_entries = [e for e in entries if e["seq"] >= start]
            if entries:
                session_journal_cursors[session_id] = entries[-1]["seq"] + 1
            else:
                session_journal_cursors[session_id] = start
            return {"session_id": session_id, "from_seq": start,
                    "to_seq": (entries[-1]["seq"] if entries else start - 1),
                    "entries": new_entries}
        result = await asyncio.to_thread(_read)
        return [TextContent(type="text", text=json.dumps(result, indent=2, default=str))]
    except KeyError as e:
        return [TextContent(type="text", text=f"Error: {e}")]
    except Exception as e:
        return [TextContent(type="text", text=f"Error reading session journal: {e}")]


async def session_clear_journal(client: MsfRpcClient, args: Dict[str, Any]) -> List[TextContent]:
    """Efface le journal d'une session et remet le curseur à 0."""
    session_id = str(args["session_id"])
    try:
        def _clear():
            sessions = client.sessions.list
            if session_id not in sessions:
                raise KeyError(f"Session {session_id} does not exist")
            session_journal_buffers.pop(session_id, None)
            session_journal_cursors.pop(session_id, None)
            return {"session_id": session_id, "cleared": True}
        result = await asyncio.to_thread(_clear)
        return [TextContent(type="text", text=json.dumps(result, indent=2))]
    except KeyError as e:
        return [TextContent(type="text", text=f"Error: {e}")]
    except Exception as e:
        return [TextContent(type="text", text=f"Error clearing session journal: {e}")]


async def _meterpreter_action(client: MsfRpcClient, session_id: str, command: str) -> str:
    """Exécute une commande Meterpreter et retourne sa sortie."""
    def _run():
        session = _get_meterpreter_session(client, session_id)
        session.write(command)
        time.sleep(2)  # même convention que interact_session
        output = session.read()
        _journal_append(session_id, f"> {command}\n{output}")
        return output
    return await asyncio.to_thread(_run)


async def session_upload(client: MsfRpcClient, args: Dict[str, Any]) -> List[TextContent]:
    """Dépose un fichier de l'ExchangeZone sur la cible (§ 8.3)."""
    session_id = str(args["session_id"])
    try:
        exchange_zone_init()
        local_path = exchange_zone_resolve(EXCHANGE_ZONE_FILES, args["local_name"])
        remote_path = str(args["remote_path"])
        if not local_path.is_file():
            return [TextContent(type="text", text=f"Error: file not found in ExchangeZone: {args['local_name']}")]
        output = await _meterpreter_action(client, session_id, f'upload "{local_path}" "{remote_path}"')
        result = {"session_id": session_id, "action": "upload", "local_file": str(local_path), "remote_path": remote_path, "output": output}
        return [TextContent(type="text", text=json.dumps(result, indent=2, default=str))]
    except ValueError as e:
        return [TextContent(type="text", text=f"Error: {e}")]
    except Exception as e:
        return [TextContent(type="text", text=f"Error uploading file: {e}")]


async def session_download(client: MsfRpcClient, args: Dict[str, Any]) -> List[TextContent]:
    """Ramène un fichier de la cible dans l'ExchangeZone (§ 8.3).

    Découvert en test réel : la commande meterpreter `download` traite la
    destination locale comme un RÉPERTOIRE et y dépose le fichier sous son
    nom distant. On télécharge donc dans files/ puis on renomme.
    """
    session_id = str(args["session_id"])
    try:
        exchange_zone_init()
        remote_path = str(args["remote_path"])
        local_path = exchange_zone_resolve(EXCHANGE_ZONE_FILES, args["local_name"])
        output = await _meterpreter_action(client, session_id, f'download "{remote_path}" "{EXCHANGE_ZONE_FILES}"')
        downloaded = EXCHANGE_ZONE_FILES / (_Path(remote_path).name or "download")
        if downloaded.is_file() and downloaded != local_path:
            downloaded.replace(local_path)
        result = {"session_id": session_id, "action": "download", "remote_path": remote_path, "local_file": str(local_path), "exists": local_path.is_file(), "output": output}
        return [TextContent(type="text", text=json.dumps(result, indent=2, default=str))]
    except ValueError as e:
        return [TextContent(type="text", text=f"Error: {e}")]
    except Exception as e:
        return [TextContent(type="text", text=f"Error downloading file: {e}")]


async def session_screenshot(client: MsfRpcClient, args: Dict[str, Any]) -> List[TextContent]:
    """Capture d'écran via Meterpreter, recopiée dans l'ExchangeZone (§ 8.3).

    Le fichier naît dans le loot de msfrpcd (INV-11, exception documentée) ;
    on le recopie vers files/, l'agent ne voit jamais le chemin d'origine.
    """
    session_id = str(args["session_id"])
    try:
        exchange_zone_init()
        output = await _meterpreter_action(client, session_id, "screenshot")
        # Le chemin du JPEG figure dans la sortie de la commande (hypothèse à
        # vérifier en test réel, voir trace d'exécution manuelle).
        import re as _re
        match = _re.search(r"(/[^ '\"]+\.(?:jpe?g|png|bmp))", output or "")
        if not match:
            return [TextContent(type="text", text=f"Error: screenshot command produced no file path. Output: {output}")]
        source = _Path(match.group(1))
        if not source.is_file():
            return [TextContent(type="text", text=f"Error: screenshot file not found at msfrpcd loot path: {source}")]
        destination = EXCHANGE_ZONE_FILES / f"screenshot-session-{session_id}{source.suffix}"
        destination.write_bytes(source.read_bytes())
        result = {"session_id": session_id, "action": "screenshot", "local_file": str(destination), "output": output}
        return [TextContent(type="text", text=json.dumps(result, indent=2, default=str))]
    except Exception as e:
        return [TextContent(type="text", text=f"Error taking screenshot: {e}")]


def _summarize_note(note: Dict[str, Any]) -> str:
    """Résume une note pour le report (§ 12.5) : la base garde tout,
    le report résume — dictionnaire aplati, valeurs tronquées à 120,
    contenu HTML réduit à 150."""
    ntype = note.get("type") or note.get("ntype") or "?"
    data = note.get("data", "")
    if isinstance(data, dict):
        parts = []
        for key, value in data.items():
            text = " ".join(str(value).split())
            if key == "content":
                text = text[:150] + ("…" if len(text) > 150 else "")
            elif len(text) > 120:
                text = text[:117] + "…"
            parts.append(f"{key}={text}")
        body = ", ".join(parts)
    else:
        body = " ".join(str(data).split())
        if len(body) > 120:
            body = body[:117] + "…"
    return f"{ntype}] {body}"


async def generate_report(client: MsfRpcClient, args: Dict[str, Any]) -> List[TextContent]:
    """Génère un report Markdown d'un workspace — lectures seules (INV-15)."""
    workspace = args.get("workspace", "default")
    try:
        exchange_zone_init()

        def _collect():
            opts = {"workspace": workspace, "limit": 1000, "offset": 0}
            return {
                "hosts": client.call("db.hosts", [opts]),
                "services": client.call("db.services", [opts]),
                "vulns": client.call("db.vulns", [opts]),
                "notes": client.call("db.notes", [opts]),
                "loots": client.call("db.loots", [opts]),
            }
        data = await asyncio.to_thread(_collect)

        def _rows(payload, key):
            if isinstance(payload, dict) and key in payload:
                return payload[key]
            if isinstance(payload, list):
                return payload
            return []

        hosts = _rows(data["hosts"], "hosts")
        services = _rows(data["services"], "services")
        vulns = _rows(data["vulns"], "vulns")
        notes = _rows(data["notes"], "notes")
        loots = _rows(data["loots"], "loots")

        lines = [
            f"# Report — workspace `{workspace}`",
            f"*Généré le {time.strftime('%Y-%m-%d %H:%M:%S')} par metasploit-mcp*",
            "",
            "## Hôtes",
        ]
        for h in hosts:
            lines.append(f"- **{h.get('address', '?')}** — état : {h.get('state', '?')}, OS : {h.get('os_name', '?')}")
        lines += ["", "## Services"]
        for s in services:
            lines.append(f"- {s.get('host', '?')}:{s.get('port', '?')}/{s.get('proto', '?')} — {s.get('name', '?')} ({s.get('state', '?')})")
        lines += ["", "## Vulnérabilités"]
        for v in vulns:
            lines.append(f"- {v.get('host', '?')} — {v.get('name', '?')}")
        lines += ["", "## Notes"]
        for n in notes:
            lines.append(f"- {n.get('host', '?')} — [{_summarize_note(n)}]")
        lines += ["", "## Loots"]
        for l in loots:
            lines.append(f"- {l.get('host', '?')} — {l.get('ltype', '?')} : {l.get('path', '?')} ({l.get('ctype', '?')})")
        content = "\n".join(lines) + "\n"

        report_name = f"report-{workspace}-{time.strftime('%Y%m%d-%H%M%S')}.md"
        # Red-team : le nom de fichier passe lui aussi par le résolveur
        # ExchangeZone — un workspace piégé (« ../.. ») ne peut plus faire
        # sortir l'écriture de reports/ (INV-10).
        report_path = exchange_zone_resolve(EXCHANGE_ZONE_REPORTS, report_name)
        report_path.write_text(content, encoding="utf-8")
        result = {
            "report_file": str(report_path),
            "workspace": workspace,
            "counts": {"hosts": len(hosts), "services": len(services), "vulns": len(vulns), "notes": len(notes), "loots": len(loots)},
        }
        return [TextContent(type="text", text=json.dumps(result, indent=2))]
    except Exception as e:
        return [TextContent(type="text", text=f"Error generating report: {e} (is the Metasploit database initialized? run 'msfdb init')")]


async def main():
    """Main entry point"""
    # Test MSF connection
    try:
        client = get_msf_client()
        logger.info("Successfully connected to Metasploit")
    except Exception as e:
        logger.error(f"Failed to connect to Metasploit: {e}")
        sys.exit(1)
    
    # Run MCP server
    async with stdio_server() as (read_stream, write_stream):
        await server.run(
            read_stream,
            write_stream,
            InitializationOptions(
                server_name="metasploit-mcp",
                server_version="1.2.1",
                capabilities=server.get_capabilities(
                    notification_options=NotificationOptions(),
                    experimental_capabilities={}
                ),
            ),
        )

if __name__ == "__main__":
    asyncio.run(main()) 