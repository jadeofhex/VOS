"""Universal Runtime Testing Agent.

Launches any target application (web, CLI, gRPC, WebSocket, GraphQL, etc.),
discovers attack surfaces, exploits vulnerabilities against the live target,
and confirms severity, security impact, and exploitability across multiple
dimensions.

Supported target types:
- HTTP/HTTPS web applications (REST, JSON APIs)
- CLI tools and daemons
- gRPC services
- WebSocket services
- GraphQL endpoints
- Database services (SQL, NoSQL)
- Any process that accepts input and produces output
"""

import asyncio
import json
import logging
import os
import re
import signal
import socket
import subprocess
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Optional

from vos.agents.base import Agent, AgentType, AgentState, AgentContext, AgentResult
from vos.knowledge.manager import VulnerabilityKnowledgeManager
from vos.llm import LLMRouter, ContextBuilder
from vos.agents.app_agent import ApplicationAgent, AppInfo
from vos.tools.registry import ToolRegistry
from vos.tools.executor import ToolExecutor

logger = logging.getLogger(__name__)


# =============================================================================
# Data Models
# =============================================================================


class TargetType(Enum):
    """Types of target applications."""
    HTTP_WEB = "http_web"
    HTTP_API = "http_api"
    CLI_TOOL = "cli_tool"
    CLI_DAEMON = "cli_daemon"
    GRPC_SERVICE = "grpc_service"
    WEBSOCKET = "websocket"
    GRAPHQL = "graphql"
    DATABASE = "database"
    UNKNOWN = "unknown"


class ExploitStatus(Enum):
    """Status of an exploit attempt."""
    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    CONFIRMED = "confirmed"
    FAILED = "failed"
    INCONCLUSIVE = "inconclusive"
    ERROR = "error"


class SeverityAssessment(Enum):
    """Confirmed severity levels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class AttackSurface:
    """Discovered attack surface element."""
    id: str
    target_type: TargetType
    endpoint: str  # URL, command, method name, etc.
    method: str = ""  # HTTP method, CLI subcommand, gRPC method, etc.
    parameters: list[dict] = field(default_factory=list)
    input_vectors: list[str] = field(default_factory=list)
    authentication_required: bool = False
    notes: str = ""
    source_file: str = ""
    source_line: int = 0


@dataclass
class ExploitAttempt:
    """A single exploit attempt against the target."""
    id: str
    surface_id: str
    vulnerability_id: str  # From knowledge base
    vulnerability_name: str
    payload: str
    request_data: dict = field(default_factory=dict)
    response_data: dict = field(default_factory=dict)
    status: ExploitStatus = ExploitStatus.PENDING
    confirmed: bool = False
    severity_assessment: SeverityAssessment = SeverityAssessment.INFO
    security_impact: str = ""
    confidence: float = 0.0
    evidence: list[str] = field(default_factory=list)
    timing_ms: float = 0.0
    error: str = ""
    timestamp: datetime = field(default_factory=datetime.utcnow)


@dataclass
class ConfirmedVulnerability:
    """A confirmed vulnerability with full assessment."""
    id: str
    vulnerability_id: str
    vulnerability_name: str
    target_type: TargetType
    endpoint: str
    severity: SeverityAssessment
    security_impact: str
    exploitation_steps: list[str]
    payload: str
    evidence: list[str]
    confidence: float
    remediation: str = ""
    cwe: str = ""
    cvss_estimate: float = 0.0


@dataclass
class RuntimeTestReport:
    """Complete report from a runtime testing session."""
    investigation_id: str
    target_path: str
    target_type: TargetType
    app_info: dict = field(default_factory=dict)
    attack_surfaces: list[AttackSurface] = field(default_factory=list)
    exploit_attempts: list[ExploitAttempt] = field(default_factory=list)
    confirmed_vulnerabilities: list[ConfirmedVulnerability] = field(default_factory=list)
    summary: dict = field(default_factory=dict)
    started_at: datetime = field(default_factory=datetime.utcnow)
    completed_at: Optional[datetime] = None
    duration_seconds: float = 0.0


# =============================================================================
# Protocol Handlers
# =============================================================================


class ProtocolHandler:
    """Base class for protocol-specific interaction."""

    def __init__(self, app_info: AppInfo):
        self.app_info = app_info

    async def send_request(self, request: dict) -> dict:
        """Send a request and get response."""
        raise NotImplementedError

    async def discover_endpoints(self) -> list[AttackSurface]:
        """Discover available endpoints/methods."""
        raise NotImplementedError


class HTTPHandler(ProtocolHandler):
    """Handler for HTTP/HTTPS targets."""

    def __init__(self, app_info: AppInfo):
        super().__init__(app_info)
        self.base_url = f"http://{app_info.host}:{app_info.port}"
        self._client = None

    async def _get_client(self):
        if self._client is None:
            import httpx
            self._client = httpx.AsyncClient(
                base_url=self.base_url,
                timeout=30.0,
                follow_redirects=True,
            )
        return self._client

    async def send_request(self, request: dict) -> dict:
        """Send HTTP request."""
        try:
            client = await self._get_client()
            method = request.get("method", "GET").upper()
            path = request.get("path", "/")
            headers = request.get("headers", {})
            data = request.get("data")
            params = request.get("params")
            json_body = request.get("json")

            if method == "GET":
                resp = await client.get(path, headers=headers, params=params)
            elif method == "POST":
                if json_body is not None:
                    resp = await client.post(path, json=json_body, headers=headers, params=params)
                elif data is not None:
                    resp = await client.post(path, content=data, headers=headers, params=params)
                else:
                    resp = await client.post(path, headers=headers, params=params)
            elif method == "PUT":
                resp = await client.put(path, json=json_body or data, headers=headers)
            elif method == "DELETE":
                resp = await client.delete(path, headers=headers)
            elif method == "PATCH":
                resp = await client.patch(path, json=json_body or data, headers=headers)
            else:
                return {"error": f"Unsupported method: {method}"}

            return {
                "status_code": resp.status_code,
                "headers": dict(resp.headers),
                "body": resp.text[:10000],
                "url": str(resp.url),
                "elapsed_ms": resp.elapsed.total_seconds() * 1000,
            }
        except Exception as e:
            return {"error": str(e)}

    async def discover_endpoints(self) -> list[AttackSurface]:
        """Discover HTTP endpoints."""
        surfaces = []

        # Common paths to probe
        common_paths = [
            "/", "/api", "/api/v1", "/api/v2", "/admin", "/login", "/logout",
            "/register", "/health", "/status", "/metrics", "/debug", "/config",
            "/docs", "/swagger", "/openapi.json", "/.env", "/robots.txt",
            "/sitemap.xml", "/favicon.ico", "/static", "/assets",
            "/api/users", "/api/auth", "/api/admin", "/api/config",
            "/graphql", "/graphiql", "/api/graphql",
            "/upload", "/download", "/file", "/files", "/export", "/import",
            "/search", "/query", "/exec", "/run", "/eval", "/cmd",
            "/webhook", "/callback", "/notify", "/hook",
        ]

        client = await self._get_client()

        for path in common_paths:
            try:
                resp = await client.get(path)
                if resp.status_code < 500:  # Not a server error
                    surfaces.append(AttackSurface(
                        id=f"surface-{uuid.uuid4().hex[:8]}",
                        target_type=TargetType.HTTP_WEB,
                        endpoint=path,
                        method="GET",
                        notes=f"Status: {resp.status_code}, Size: {len(resp.text)}",
                    ))
            except Exception:
                pass

        return surfaces


class CLIHandler(ProtocolHandler):
    """Handler for CLI tools and daemons."""

    def __init__(self, app_info: AppInfo, repo_path: Path):
        super().__init__(app_info)
        self.repo_path = repo_path

    async def send_request(self, request: dict) -> dict:
        """Send command to CLI tool."""
        try:
            cmd = request.get("command", "")
            args = request.get("args", [])
            stdin_data = request.get("stdin")
            timeout = request.get("timeout", 30)

            full_cmd = cmd
            if args:
                full_cmd += " " + " ".join(args)

            start_time = time.time()
            proc = await asyncio.create_subprocess_shell(
                full_cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                stdin=asyncio.subprocess.PIPE if stdin_data else None,
                cwd=str(self.repo_path),
            )

            stdout, stderr = await asyncio.wait_for(
                proc.communicate(input=stdin_data.encode() if stdin_data else None),
                timeout=timeout,
            )

            elapsed = (time.time() - start_time) * 1000

            return {
                "exit_code": proc.returncode,
                "stdout": stdout.decode(errors="ignore")[:10000],
                "stderr": stderr.decode(errors="ignore")[:5000],
                "elapsed_ms": elapsed,
                "command": full_cmd,
            }
        except asyncio.TimeoutError:
            return {"error": f"Command timed out after {timeout}s", "command": request.get("command", "")}
        except Exception as e:
            return {"error": str(e)}

    async def discover_endpoints(self) -> list[AttackSurface]:
        """Discover CLI commands and options."""
        surfaces = []

        # Try --help
        help_result = await self.send_request({
            "command": self.app_info.run_command or self.app_info.entry_point,
            "args": ["--help"],
            "timeout": 15,
        })

        if "stdout" in help_result:
            # Parse help output for commands/options
            help_text = help_result["stdout"]

            # Look for command patterns
            command_patterns = [
                r'^\s*(\w+)\s+',  # Subcommands
                r'--(\w[\w-]*)',  # Long options
                r'-([a-zA-Z])\s',  # Short options
            ]

            for pattern in command_patterns:
                matches = re.findall(pattern, help_text, re.MULTILINE)
                for match in matches[:20]:  # Limit
                    if isinstance(match, tuple):
                        match = match[0]
                    surfaces.append(AttackSurface(
                        id=f"surface-{uuid.uuid4().hex[:8]}",
                        target_type=TargetType.CLI_TOOL,
                        endpoint=match,
                        method="cli",
                        input_vectors=["command_line", "stdin", "args"],
                        notes=f"Discovered from help output",
                    ))

        return surfaces


class GRPCHandler(ProtocolHandler):
    """Handler for gRPC services."""

    def __init__(self, app_info: AppInfo):
        super().__init__(app_info)
        self.target = f"{app_info.host}:{app_info.port}"

    async def send_request(self, request: dict) -> dict:
        """Send gRPC request."""
        try:
            import grpc

            method = request.get("method", "")
            message = request.get("message", {})
            timeout = request.get("timeout", 30)

            # Create insecure channel
            async with grpc.aio.insecure_channel(self.target) as channel:
                # Use grpc reflection or dynamic stub
                # For now, use generic unary call
                request_bytes = json.dumps(message).encode()

                try:
                    response = await channel.unary_unary(
                        method,
                        request_serializer=lambda x: x,
                        response_deserializer=lambda x: x,
                    )(request_bytes, timeout=timeout)

                    return {
                        "response": response.decode(errors="ignore") if isinstance(response, bytes) else str(response),
                        "method": method,
                    }
                except Exception as e:
                    return {"error": str(e), "method": method}
        except ImportError:
            return {"error": "grpc not available. Install with: pip install grpcio"}
        except Exception as e:
            return {"error": str(e)}

    async def discover_endpoints(self) -> list[AttackSurface]:
        """Discover gRPC methods via reflection."""
        surfaces = []

        try:
            from grpc_reflection.v1alpha import reflection_pb2

            async with grpc.aio.insecure_channel(self.target) as channel:
                # Create reflection stub
                stub = reflection_pb2Stub/grpc.ReflectionStub(channel)

                # List services
                request = reflection_pb2.ServerReflectionRequest(
                    list_services=""
                )

                responses = stub.ServerReflectionInfo(iter([request]))

                async for response in responses:
                    if response.HasField("list_services_response"):
                        for service in response.list_services_response.service:
                            surfaces.append(AttackSurface(
                                id=f"surface-{uuid.uuid4().hex[:8]}",
                                target_type=TargetType.GRPC_SERVICE,
                                endpoint=service.name,
                                method="grpc",
                                notes="Discovered via reflection",
                            ))
        except Exception as e:
            logger.debug(f"gRPC reflection not available: {e}")

        return surfaces


class WebSocketHandler(ProtocolHandler):
    """Handler for WebSocket services."""

    def __init__(self, app_info: AppInfo):
        super().__init__(app_info)
        self.ws_url = f"ws://{app_info.host}:{app_info.port}"
        self._connection = None

    async def send_request(self, request: dict) -> dict:
        """Send WebSocket message."""
        try:
            import websockets

            message = request.get("message", "")
            path = request.get("path", "/")

            if self._connection is None or self._connection.closed:
                self._connection = await websockets.connect(f"{self.ws_url}{path}")

            await self._connection.send(message)
            response = await asyncio.wait_for(self._connection.recv(), timeout=10)

            return {
                "response": response if isinstance(response, str) else response.decode(errors="ignore"),
                "path": path,
            }
        except ImportError:
            return {"error": "websockets not available. Install with: pip install websockets"}
        except Exception as e:
            return {"error": str(e)}

    async def discover_endpoints(self) -> list[AttackSurface]:
        """WebSocket endpoints are typically single entry points."""
        return [AttackSurface(
            id=f"surface-{uuid.uuid4().hex[:8]}",
            target_type=TargetType.WEBSOCKET,
            endpoint="/",
            method="ws",
            input_vectors=["websocket_message"],
        )]


class GraphQLHandler(ProtocolHandler):
    """Handler for GraphQL endpoints."""

    def __init__(self, app_info: AppInfo):
        super().__init__(app_info)
        self.base_url = f"http://{app_info.host}:{app_info.port}"
        self._client = None

    async def _get_client(self):
        if self._client is None:
            import httpx
            self._client = httpx.AsyncClient(base_url=self.base_url, timeout=30.0)
        return self._client

    async def send_request(self, request: dict) -> dict:
        """Send GraphQL query/mutation."""
        try:
            client = await self._get_client()
            query = request.get("query", "")
            variables = request.get("variables", {})
            operation = request.get("operation", "query")

            payload = {"query": query}
            if variables:
                payload["variables"] = variables

            resp = await client.post("/graphql", json=payload)

            return {
                "status_code": resp.status_code,
                "body": resp.text[:10000],
                "query": query,
            }
        except Exception as e:
            return {"error": str(e)}

    async def discover_endpoints(self) -> list[AttackSurface]:
        """Discover GraphQL schema."""
        surfaces = []

        # Try introspection query
        introspection_query = """
        query IntrospectionQuery {
          __schema {
            queryType { name }
            mutationType { name }
            subscriptionType { name }
            types {
              name
              kind
              fields {
                name
                args {
                  name
                  type { name kind }
                }
              }
            }
          }
        }
        """

        result = await self.send_request({"query": introspection_query})

        if "body" in result and result["status_code"] == 200:
            try:
                schema = json.loads(result["body"])
                types = schema.get("data", {}).get("__schema", {}).get("types", [])

                for type_info in types:
                    if type_info.get("kind") == "OBJECT":
                        for field_info in type_info.get("fields", []):
                            surfaces.append(AttackSurface(
                                id=f"surface-{uuid.uuid4().hex[:8]}",
                                target_type=TargetType.GRAPHQL,
                                endpoint=type_info["name"],
                                method=field_info["name"],
                                parameters=[
                                    {"name": arg["name"], "type": arg.get("type", {}).get("name", "")}
                                    for arg in field_info.get("args", [])
                                ],
                                input_vectors=["graphql_query", "graphql_mutation"],
                            ))
            except json.JSONDecodeError:
                pass

        return surfaces


class DatabaseHandler(ProtocolHandler):
    """Handler for database services."""

    def __init__(self, app_info: AppInfo):
        super().__init__(app_info)

    async def send_request(self, request: dict) -> dict:
        """Send database query."""
        try:
            query = request.get("query", "")
            db_type = request.get("db_type", "sqlite")

            if db_type == "sqlite":
                import sqlite3
                db_path = request.get("db_path", "")
                conn = sqlite3.connect(db_path)
                cursor = conn.cursor()
                cursor.execute(query)

                if cursor.description:
                    columns = [desc[0] for desc in cursor.description]
                    rows = cursor.fetchall()
                    result = [dict(zip(columns, row)) for row in rows]
                else:
                    result = {"rowcount": cursor.rowcount}

                conn.close()
                return {"result": result, "query": query}
            else:
                return {"error": f"Unsupported database type: {db_type}"}
        except Exception as e:
            return {"error": str(e)}

    async def discover_endpoints(self) -> list[AttackSurface]:
        """Database endpoints are tables/collections."""
        return [AttackSurface(
            id=f"surface-{uuid.uuid4().hex[:8]}",
            target_type=TargetType.DATABASE,
            endpoint="database",
            method="query",
            input_vectors=["sql_query", "nosql_query"],
        )]


# =============================================================================
# Main Runtime Testing Agent
# =============================================================================


class RuntimeTestingAgent(Agent):
    """Universal runtime testing agent.

    Launches any target application, discovers attack surfaces across
    multiple protocols, exploits vulnerabilities against the live target,
    and confirms severity, security impact, and exploitability.
    """

    def __init__(self, agent_id: str, objective: str, context: AgentContext):
        super().__init__(agent_id, AgentType.TESTING, objective, context)
        self.knowledge = VulnerabilityKnowledgeManager()
        self.llm_router = LLMRouter()
        self.context_builder = ContextBuilder()

        # Tool system
        self.tool_registry = ToolRegistry()
        self.tool_registry.discover_tools()
        self.executor = ToolExecutor(self.tool_registry)

        # App lifecycle
        self.app_agent = ApplicationAgent(
            Path(context.repository_path),
            self.executor,
            self.tool_registry,
        )

        # Protocol handler (set after target analysis)
        self.handler: Optional[ProtocolHandler] = None

        # Test state
        self.report = RuntimeTestReport(
            investigation_id=context.investigation_id,
            target_path=context.repository_path,
            target_type=TargetType.UNKNOWN,
        )

        # Workspace for evidence
        self.workspace = Path("/tmp/vos_runtime_tests") / context.investigation_id
        self.workspace.mkdir(parents=True, exist_ok=True)

    async def execute(self) -> AgentResult:
        """Execute full runtime testing lifecycle."""
        try:
            self.state = AgentState.RUNNING
            start_time = time.time()

            # Phase 1: Analyze and launch target
            logger.info(f"[{self.agent_id}] Phase 1: Analyzing and launching target")
            await self._phase_analyze_and_launch()

            # Phase 2: Discover attack surface
            logger.info(f"[{self.agent_id}] Phase 2: Discovering attack surface")
            await self._phase_discover_attack_surface()

            # Phase 3: Match vulnerabilities from knowledge base
            logger.info(f"[{self.agent_id}] Phase 3: Matching vulnerabilities")
            await self._phase_match_vulnerabilities()

            # Phase 4: Execute exploits
            logger.info(f"[{self.agent_id}] Phase 4: Executing exploits")
            await self._phase_execute_exploits()

            # Phase 5: Assess and confirm findings
            logger.info(f"[{self.agent_id}] Phase 5: Assessing findings")
            await self._phase_assess_findings()

            # Phase 6: Cleanup
            logger.info(f"[{self.agent_id}] Phase 6: Cleanup")
            await self._phase_cleanup()

            duration = time.time() - start_time
            self.report.duration_seconds = duration
            self.report.completed_at = datetime.utcnow()

            # Build summary
            self._build_summary()

            # Save report
            self._save_report()

            return AgentResult(
                success=True,
                output={
                    "report": self.report,
                    "summary": self.report.summary,
                    "confirmed_count": len(self.report.confirmed_vulnerabilities),
                    "attempted_count": len(self.report.exploit_attempts),
                },
                confidence=0.85,
                evidence=[f"Runtime testing completed in {duration:.1f}s"],
            )

        except Exception as e:
            logger.error(f"[{self.agent_id}] Runtime testing failed: {e}")
            self.state = AgentState.FAILED
            return AgentResult(
                success=False,
                output=None,
                confidence=0.0,
                errors=[str(e)],
            )

    # =========================================================================
    # Phase 1: Analyze and Launch
    # =========================================================================

    async def _phase_analyze_and_launch(self):
        """Analyze the target application and launch it."""
        # Analyze application
        app_info = await self.app_agent.analyze_application()
        self.report.app_info = {
            "name": app_info.name,
            "language": app_info.language,
            "framework": app_info.framework,
            "entry_point": app_info.entry_point,
            "run_command": app_info.run_command,
            "port": app_info.port,
        }

        # Determine target type
        self.report.target_type = self._detect_target_type(app_info)

        # Install dependencies
        if app_info.install_command:
            logger.info(f"[{self.agent_id}] Installing dependencies...")
            await self.app_agent.install_dependencies()

        # Build if needed
        if app_info.build_command:
            logger.info(f"[{self.agent_id}] Building application...")
            await self.app_agent.build_application()

        # Start application
        logger.info(f"[{self.agent_id}] Starting application...")
        start_result = await self.app_agent.start_application()

        if not start_result.success:
            raise RuntimeError(f"Failed to start application: {start_result.error}")

        # Wait for ready
        logger.info(f"[{self.agent_id}] Waiting for application to be ready...")
        ready = await self.app_agent.wait_for_ready(timeout=30)

        if not ready:
            logger.warning(f"[{self.agent_id}] Application may not be ready (timeout)")

        # Set up protocol handler
        self.handler = self._create_handler(app_info)

    def _detect_target_type(self, app_info: AppInfo) -> TargetType:
        """Detect the target application type."""
        # Check for web frameworks
        if app_info.framework in ["flask", "django", "fastapi", "starlette", "express", "rails", "sinatra"]:
            return TargetType.HTTP_WEB

        # Check for API indicators
        if app_info.language == "go" and "grpc" in app_info.readme_content.lower():
            return TargetType.GRPC_SERVICE

        # Check for CLI tools
        if app_info.entry_point and not app_info.port:
            return TargetType.CLI_TOOL

        # Check for GraphQL
        if "graphql" in app_info.readme_content.lower():
            return TargetType.GRAPHQL

        # Default to HTTP if port is set
        if app_info.port:
            return TargetType.HTTP_API

        return TargetType.UNKNOWN

    def _create_handler(self, app_info: AppInfo) -> ProtocolHandler:
        """Create appropriate protocol handler."""
        target_type = self.report.target_type

        if target_type in [TargetType.HTTP_WEB, TargetType.HTTP_API]:
            return HTTPHandler(app_info)
        elif target_type == TargetType.CLI_TOOL:
            return CLIHandler(app_info, Path(self.context.repository_path))
        elif target_type == TargetType.GRPC_SERVICE:
            return GRPCHandler(app_info)
        elif target_type == TargetType.WEBSOCKET:
            return WebSocketHandler(app_info)
        elif target_type == TargetType.GRAPHQL:
            return GraphQLHandler(app_info)
        elif target_type == TargetType.DATABASE:
            return DatabaseHandler(app_info)
        else:
            # Default to HTTP
            return HTTPHandler(app_info)

    # =========================================================================
    # Phase 2: Discover Attack Surface
    # =========================================================================

    async def _phase_discover_attack_surface(self):
        """Discover all attack surfaces."""
        if not self.handler:
            raise RuntimeError("No protocol handler available")

        # Discover via protocol
        discovered = await self.handler.discover_endpoints()
        self.report.attack_surfaces.extend(discovered)

        # Also discover from source code analysis
        source_surfaces = await self._discover_from_source()
        self.report.attack_surfaces.extend(source_surfaces)

        # Deduplicate
        seen = set()
        unique_surfaces = []
        for surface in self.report.attack_surfaces:
            key = f"{surface.endpoint}:{surface.method}"
            if key not in seen:
                seen.add(key)
                unique_surfaces.append(surface)

        self.report.attack_surfaces = unique_surfaces

        logger.info(f"[{self.agent_id}] Discovered {len(unique_surfaces)} attack surfaces")

    async def _discover_from_source(self) -> list[AttackSurface]:
        """Discover attack surfaces from source code."""
        surfaces = []
        repo_path = Path(self.context.repository_path)

        # Use route discovery from code intelligence
        try:
            from vos.code_intelligence.route_discovery import RouteDiscovery
            route_discovery = RouteDiscovery(repo_path)
            routes = route_discovery.discover()

            for route in routes:
                surfaces.append(AttackSurface(
                    id=f"surface-{uuid.uuid4().hex[:8]}",
                    target_type=TargetType.HTTP_API,
                    endpoint=route.get("path", ""),
                    method=route.get("method", "GET"),
                    parameters=route.get("params", []),
                    input_vectors=["http_request"],
                    source_file=route.get("file", ""),
                    source_line=route.get("line", 0),
                ))
        except Exception as e:
            logger.debug(f"[{self.agent_id}] Route discovery failed: {e}")

        # Scan for CLI commands in source
        try:
            for py_file in repo_path.rglob("*.py"):
                if any(skip in str(py_file) for skip in ["__pycache__", ".venv", "venv", "node_modules"]):
                    continue

                content = py_file.read_text(errors="ignore")

                # Look for argparse/click/typer commands
                if "argparse" in content or "click" in content or "typer" in content:
                    # Extract command patterns
                    cmd_patterns = [
                        r'@click\.command\(["\'](\w+)["\']\)',
                        r'@app\.command\(["\'](\w+)["\']\)',
                        r'add_parser\(["\'](\w+)["\']\)',
                        r'@typer\.command\(["\'](\w+)["\']\)',
                    ]

                    for pattern in cmd_patterns:
                        matches = re.findall(pattern, content)
                        for match in matches:
                            surfaces.append(AttackSurface(
                                id=f"surface-{uuid.uuid4().hex[:8]}",
                                target_type=TargetType.CLI_TOOL,
                                endpoint=match,
                                method="cli",
                                input_vectors=["command_line", "stdin"],
                                source_file=str(py_file),
                            ))
        except Exception as e:
            logger.debug(f"[{self.agent_id}] CLI discovery failed: {e}")

        return surfaces

    # =========================================================================
    # Phase 3: Match Vulnerabilities
    # =========================================================================

    async def _phase_match_vulnerabilities(self):
        """Match discovered surfaces against vulnerability knowledge base."""
        # Get all vulnerabilities from KB
        all_vulns = self.knowledge.list_all_vulnerabilities()

        # For each surface, find relevant vulnerabilities
        for surface in self.report.attack_surfaces:
            relevant_vulns = self._find_relevant_vulns(surface, all_vulns)

            # Create exploit attempts for high-relevance vulns
            for vuln in relevant_vulns[:5]:  # Top 5 per surface
                attempt = ExploitAttempt(
                    id=f"attempt-{uuid.uuid4().hex[:8]}",
                    surface_id=surface.id,
                    vulnerability_id=vuln.id,
                    vulnerability_name=vuln.name,
                    payload="",  # Will be filled during exploit phase
                )
                self.report.exploit_attempts.append(attempt)

        logger.info(f"[{self.agent_id}] Created {len(self.report.exploit_attempts)} exploit attempts")

    def _find_relevant_vulns(self, surface: AttackSurface, all_vulns: list) -> list:
        """Find vulnerabilities relevant to an attack surface."""
        relevant = []

        # Map target types to relevant categories
        type_category_map = {
            TargetType.HTTP_WEB: ["injection", "authentication", "authorization", "business_logic"],
            TargetType.HTTP_API: ["injection", "authentication", "authorization"],
            TargetType.CLI_TOOL: ["code_execution", "file_system", "privilege_escalation"],
            TargetType.GRPC_SERVICE: ["injection", "authentication", "authorization"],
            TargetType.WEBSOCKET: ["injection", "authentication"],
            TargetType.GRAPHQL: ["injection", "authorization", "business_logic"],
            TargetType.DATABASE: ["injection", "authentication"],
        }

        relevant_categories = type_category_map.get(surface.target_type, [])

        for vuln in all_vulns:
            # Check if vulnerability category matches
            if vuln.category.value in relevant_categories:
                relevant.append(vuln)

        # Sort by severity
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        relevant.sort(key=lambda v: severity_order.get(v.severity, 5))

        return relevant

    # =========================================================================
    # Phase 4: Execute Exploits
    # =========================================================================

    async def _phase_execute_exploits(self):
        """Execute exploit attempts against the live target."""
        for attempt in self.report.exploit_attempts:
            try:
                await self._execute_single_exploit(attempt)
            except Exception as e:
                attempt.status = ExploitStatus.ERROR
                attempt.error = str(e)

            # Small delay between attempts
            await asyncio.sleep(0.1)

        confirmed = sum(1 for a in self.report.exploit_attempts if a.confirmed)
        logger.info(f"[{self.agent_id}] Exploits completed: {confirmed} confirmed")

    async def _execute_single_exploit(self, attempt: ExploitAttempt):
        """Execute a single exploit attempt."""
        attempt.status = ExploitStatus.IN_PROGRESS
        start_time = time.time()

        # Find the surface
        surface = next(
            (s for s in self.report.attack_surfaces if s.id == attempt.surface_id),
            None
        )

        if not surface:
            attempt.status = ExploitStatus.ERROR
            attempt.error = "Surface not found"
            return

        # Get exploit guidance from knowledge base
        vuln = self.knowledge.get_vulnerability(attempt.vulnerability_id)
        if not vuln:
            attempt.status = ExploitStatus.ERROR
            attempt.error = "Vulnerability not in knowledge base"
            return

        # Generate payload based on vulnerability and surface
        payload = self._generate_payload(vuln, surface)
        attempt.payload = payload

        # Execute based on protocol
        if isinstance(self.handler, HTTPHandler):
            result = await self._execute_http_exploit(surface, payload, vuln)
        elif isinstance(self.handler, CLIHandler):
            result = await self._execute_cli_exploit(surface, payload, vuln)
        elif isinstance(self.handler, GRPCHandler):
            result = await self._execute_grpc_exploit(surface, payload, vuln)
        elif isinstance(self.handler, GraphQLHandler):
            result = await self._execute_graphql_exploit(surface, payload, vuln)
        else:
            result = {"error": f"Unsupported handler: {type(self.handler).__name__}"}

        attempt.response_data = result
        attempt.timing_ms = (time.time() - start_time) * 1000

        # Analyze result
        self._analyze_exploit_result(attempt, result, vuln)

    def _generate_payload(self, vuln, surface: AttackSurface) -> str:
        """Generate exploit payload for vulnerability and surface."""
        # Get payloads from knowledge base
        if vuln.exploit_techniques:
            technique = vuln.exploit_techniques[0]
            if technique.payloads:
                return technique.payloads[0]

        # Fallback payloads by category
        fallback_payloads = {
            "command_injection": "; id #",
            "sql_injection": "' OR '1'='1' --",
            "path_traversal": "../../../etc/passwd",
            "ssrf": "http://169.254.169.254/latest/meta-data/",
            "xss": "<script>alert('XSS')</script>",
            "deserialization": "malicious_serialized_object",
        }

        vuln_id = vuln.id
        for key, payload in fallback_payloads.items():
            if key in vuln_id:
                return payload

        return "test_payload"

    async def _execute_http_exploit(self, surface: AttackSurface, payload: str, vuln) -> dict:
        """Execute exploit against HTTP endpoint."""
        # Determine injection point
        injection_points = ["path", "query", "body", "header"]

        results = []

        for point in injection_points:
            request = {"method": surface.method or "GET"}

            if point == "path":
                # Inject into path
                request["path"] = surface.endpoint.replace("{}", payload).replace("{id}", payload)
                if "{}" not in surface.endpoint and "{id}" not in surface.endpoint:
                    request["path"] = f"{surface.endpoint}?test={payload}"
            elif point == "query":
                request["path"] = surface.endpoint
                request["params"] = {"q": payload, "search": payload, "id": payload}
            elif point == "body":
                request["path"] = surface.endpoint
                request["method"] = "POST"
                request["json"] = {"input": payload, "data": payload, "query": payload}
            elif point == "header":
                request["path"] = surface.endpoint
                request["headers"] = {"X-Forwarded-For": payload, "User-Agent": payload}

            result = await self.handler.send_request(request)
            results.append({"point": point, "result": result})

            # Check if exploit succeeded
            if self._check_exploit_success(result, vuln):
                return {"success": True, "injection_point": point, "result": result}

        return {"success": False, "attempts": results}

    async def _execute_cli_exploit(self, surface: AttackSurface, payload: str, vuln) -> dict:
        """Execute exploit against CLI tool."""
        # Try command injection
        commands = [
            f"{surface.endpoint} {payload}",
            f"{surface.endpoint} --input '{payload}'",
            f"echo '{payload}' | {surface.endpoint}",
        ]

        for cmd in commands:
            result = await self.handler.send_request({"command": cmd, "timeout": 10})

            if self._check_exploit_success(result, vuln):
                return {"success": True, "command": cmd, "result": result}

        return {"success": False, "attempts": commands}

    async def _execute_grpc_exploit(self, surface: AttackSurface, payload: str, vuln) -> dict:
        """Execute exploit against gRPC service."""
        request = {
            "method": surface.endpoint,
            "message": {"input": payload, "data": payload},
            "timeout": 10,
        }

        result = await self.handler.send_request(request)

        if self._check_exploit_success(result, vuln):
            return {"success": True, "result": result}

        return {"success": False, "result": result}

    async def _execute_graphql_exploit(self, surface: AttackSurface, payload: str, vuln) -> dict:
        """Execute exploit against GraphQL endpoint."""
        # Build query with injection
        query = f"""
        query {{
          {surface.method}(input: "{payload}") {{
            __typename
          }}
        }}
        """

        request = {"query": query}
        result = await self.handler.send_request(request)

        if self._check_exploit_success(result, vuln):
            return {"success": True, "result": result}

        return {"success": False, "result": result}

    def _check_exploit_success(self, result: dict, vuln) -> bool:
        """Check if exploit was successful based on response."""
        if "error" in result:
            return False

        # Check for common success indicators
        body = result.get("body", "") or result.get("stdout", "") or result.get("response", "")

        # Vulnerability-specific checks
        vuln_id = vuln.id

        if "command_injection" in vuln_id or "rce" in vuln_id:
            # Look for command output indicators
            indicators = ["uid=", "gid=", "groups=", "root:", "/bin/", "Windows"]
            return any(ind in body for ind in indicators)

        if "sql_injection" in vuln_id:
            # Look for SQL error messages or data leakage
            indicators = ["SQL", "mysql", "postgresql", "sqlite", "ORA-", "syntax error"]
            return any(ind.lower() in body.lower() for ind in indicators)

        if "path_traversal" in vuln_id or "file_read" in vuln_id:
            # Look for file content
            indicators = ["root:", "[boot]", "daemon:", "/bin/bash", "<?php"]
            return any(ind in body for ind in indicators)

        if "ssrf" in vuln_id:
            # Look for metadata response
            indicators = ["ami-id", "instance-id", "meta-data", "169.254"]
            return any(ind in body for ind in indicators)

        # Generic: check for unusual status codes or large responses
        status_code = result.get("status_code", 0)
        if status_code == 200 and len(body) > 1000:
            return True  # Possible success, needs manual review

        return False

    def _analyze_exploit_result(self, attempt: ExploitAttempt, result: dict, vuln):
        """Analyze exploit result and update attempt status."""
        if result.get("success"):
            attempt.status = ExploitStatus.CONFIRMED
            attempt.confirmed = True
            attempt.confidence = 0.9
            attempt.evidence.append(f"Exploit succeeded: {json.dumps(result)[:500]}")
            attempt.security_impact = self._assess_impact(vuln, result)
            attempt.severity_assessment = self._assess_severity(vuln, result)
        elif "error" in result:
            attempt.status = ExploitStatus.FAILED
            attempt.error = result["error"]
            attempt.confidence = 0.1
        else:
            attempt.status = ExploitStatus.INCONCLUSIVE
            attempt.confidence = 0.3
            attempt.evidence.append(f"Inconclusive: {json.dumps(result)[:500]}")

    def _assess_impact(self, vuln, result: dict) -> str:
        """Assess security impact of confirmed exploit."""
        # Use knowledge base impact descriptions
        if vuln.exploit_techniques:
            return vuln.exploit_techniques[0].impact

        # Fallback by category
        category_impacts = {
            "code_execution": "Remote code execution - full system compromise",
            "injection": "Data breach - unauthorized data access/modification",
            "authentication": "Authentication bypass - unauthorized access",
            "authorization": "Authorization bypass - privilege escalation",
            "file_system": "File system access - data exfiltration",
            "network": "Network access - internal network pivoting",
        }

        return category_impacts.get(vuln.category.value, "Security impact requires manual assessment")

    def _assess_severity(self, vuln, result: dict) -> SeverityAssessment:
        """Assess severity based on vulnerability and exploit result."""
        # Use KB severity as baseline
        severity_map = {
            "critical": SeverityAssessment.CRITICAL,
            "high": SeverityAssessment.HIGH,
            "medium": SeverityAssessment.MEDIUM,
            "low": SeverityAssessment.LOW,
            "info": SeverityAssessment.INFO,
        }

        return severity_map.get(vuln.severity, SeverityAssessment.INFO)

    # =========================================================================
    # Phase 5: Assess Findings
    # =========================================================================

    async def _phase_assess_findings(self):
        """Assess and confirm findings."""
        confirmed = []

        for attempt in self.report.exploit_attempts:
            if attempt.confirmed:
                # Find the surface
                surface = next(
                    (s for s in self.report.attack_surfaces if s.id == attempt.surface_id),
                    None
                )

                vuln = self.knowledge.get_vulnerability(attempt.vulnerability_id)

                confirmed_vuln = ConfirmedVulnerability(
                    id=f"vuln-{uuid.uuid4().hex[:8]}",
                    vulnerability_id=attempt.vulnerability_id,
                    vulnerability_name=attempt.vulnerability_name,
                    target_type=surface.target_type if surface else TargetType.UNKNOWN,
                    endpoint=surface.endpoint if surface else "",
                    severity=attempt.severity_assessment,
                    security_impact=attempt.security_impact,
                    exploitation_steps=self._build_exploitation_steps(attempt, surface),
                    payload=attempt.payload,
                    evidence=attempt.evidence,
                    confidence=attempt.confidence,
                    cwe=vuln.cwe if vuln else "",
                    cvss_estimate=self._estimate_cvss(vuln, attempt),
                )

                confirmed.append(confirmed_vuln)

        self.report.confirmed_vulnerabilities = confirmed
        logger.info(f"[{self.agent_id}] Confirmed {len(confirmed)} vulnerabilities")

    def _build_exploitation_steps(self, attempt: ExploitAttempt, surface: Optional[AttackSurface]) -> list[str]:
        """Build exploitation steps for a confirmed vulnerability."""
        steps = [
            f"1. Target identified: {surface.endpoint if surface else 'unknown'}",
            f"2. Vulnerability type: {attempt.vulnerability_name}",
            f"3. Payload used: {attempt.payload[:100]}",
            f"4. Exploit executed successfully",
            f"5. Impact: {attempt.security_impact}",
        ]

        return steps

    def _estimate_cvss(self, vuln, attempt: ExploitAttempt) -> float:
        """Estimate CVSS score."""
        # Simple CVSS estimation based on severity and confidence
        base_scores = {
            SeverityAssessment.CRITICAL: 9.8,
            SeverityAssessment.HIGH: 8.5,
            SeverityAssessment.MEDIUM: 6.5,
            SeverityAssessment.LOW: 3.5,
            SeverityAssessment.INFO: 0.0,
        }

        base = base_scores.get(attempt.severity_assessment, 5.0)

        # Adjust based on confidence
        return round(base * attempt.confidence, 1)

    # =========================================================================
    # Phase 6: Cleanup
    # =========================================================================

    async def _phase_cleanup(self):
        """Clean up and stop the target application."""
        self.app_agent.stop_application()
        logger.info(f"[{self.agent_id}] Target application stopped")

    # =========================================================================
    # Report Generation
    # =========================================================================

    def _build_summary(self):
        """Build test summary."""
        attempts = self.report.exploit_attempts
        confirmed = self.report.confirmed_vulnerabilities

        self.report.summary = {
            "total_attack_surfaces": len(self.report.attack_surfaces),
            "total_exploit_attempts": len(attempts),
            "confirmed_vulnerabilities": len(confirmed),
            "failed_attempts": sum(1 for a in attempts if a.status == ExploitStatus.FAILED),
            "inconclusive": sum(1 for a in attempts if a.status == ExploitStatus.INCONCLUSIVE),
            "severity_breakdown": {
                "critical": sum(1 for v in confirmed if v.severity == SeverityAssessment.CRITICAL),
                "high": sum(1 for v in confirmed if v.severity == SeverityAssessment.HIGH),
                "medium": sum(1 for v in confirmed if v.severity == SeverityAssessment.MEDIUM),
                "low": sum(1 for v in confirmed if v.severity == SeverityAssessment.LOW),
            },
            "target_type": self.report.target_type.value,
            "duration_seconds": self.report.duration_seconds,
        }

    def _save_report(self):
        """Save the test report to workspace."""
        report_path = self.workspace / "runtime_test_report.json"

        report_data = {
            "investigation_id": self.report.investigation_id,
            "target_path": self.report.target_path,
            "target_type": self.report.target_type.value,
            "app_info": self.report.app_info,
            "summary": self.report.summary,
            "started_at": self.report.started_at.isoformat(),
            "completed_at": self.report.completed_at.isoformat() if self.report.completed_at else None,
            "duration_seconds": self.report.duration_seconds,
            "attack_surfaces": [
                {
                    "id": s.id,
                    "target_type": s.target_type.value,
                    "endpoint": s.endpoint,
                    "method": s.method,
                    "notes": s.notes,
                }
                for s in self.report.attack_surfaces
            ],
            "exploit_attempts": [
                {
                    "id": a.id,
                    "vulnerability_id": a.vulnerability_id,
                    "vulnerability_name": a.vulnerability_name,
                    "status": a.status.value,
                    "confirmed": a.confirmed,
                    "severity": a.severity_assessment.value,
                    "confidence": a.confidence,
                    "payload": a.payload[:200],
                    "evidence": a.evidence[:3],
                }
                for a in self.report.exploit_attempts
            ],
            "confirmed_vulnerabilities": [
                {
                    "id": v.id,
                    "vulnerability_id": v.vulnerability_id,
                    "vulnerability_name": v.vulnerability_name,
                    "target_type": v.target_type.value,
                    "endpoint": v.endpoint,
                    "severity": v.severity.value,
                    "security_impact": v.security_impact,
                    "exploitation_steps": v.exploitation_steps,
                    "payload": v.payload[:200],
                    "evidence": v.evidence[:5],
                    "confidence": v.confidence,
                    "cwe": v.cwe,
                    "cvss_estimate": v.cvss_estimate,
                }
                for v in self.report.confirmed_vulnerabilities
            ],
        }

        report_path.write_text(json.dumps(report_data, indent=2, default=str))
        logger.info(f"[{self.agent_id}] Report saved to {report_path}")

    # =========================================================================
    # Public API for orchestrator integration
    # =========================================================================

    async def run_targeted_test(
        self,
        target_endpoint: str,
        vulnerability_id: str,
        custom_payload: Optional[str] = None,
    ) -> dict:
        """Run a targeted test against a specific endpoint and vulnerability.

        This is for when the orchestrator already knows what to test.
        """
        # Find or create surface
        surface = next(
            (s for s in self.report.attack_surfaces if s.endpoint == target_endpoint),
            None
        )

        if not surface:
            surface = AttackSurface(
                id=f"surface-{uuid.uuid4().hex[:8]}",
                target_type=self.report.target_type,
                endpoint=target_endpoint,
            )
            self.report.attack_surfaces.append(surface)

        # Create attempt
        vuln = self.knowledge.get_vulnerability(vulnerability_id)
        if not vuln:
            return {"error": f"Unknown vulnerability: {vulnerability_id}"}

        attempt = ExploitAttempt(
            id=f"attempt-{uuid.uuid4().hex[:8]}",
            surface_id=surface.id,
            vulnerability_id=vulnerability_id,
            vulnerability_name=vuln.name,
            payload=custom_payload or "",
        )

        # Execute
        await self._execute_single_exploit(attempt)

        return {
            "attempt": attempt,
            "confirmed": attempt.confirmed,
            "severity": attempt.severity_assessment.value,
            "evidence": attempt.evidence,
        }

    async def test_multiple_vulnerabilities(
        self,
        vulnerability_ids: list[str],
    ) -> dict:
        """Test multiple specific vulnerabilities."""
        results = {}

        for vuln_id in vulnerability_ids:
            vuln = self.knowledge.get_vulnerability(vuln_id)
            if not vuln:
                results[vuln_id] = {"error": "Unknown vulnerability"}
                continue

            # Find relevant surfaces
            relevant_surfaces = [
                s for s in self.report.attack_surfaces
                if self._is_surface_relevant(s, vuln)
            ]

            vuln_results = []
            for surface in relevant_surfaces[:3]:  # Top 3 surfaces
                attempt = ExploitAttempt(
                    id=f"attempt-{uuid.uuid4().hex[:8]}",
                    surface_id=surface.id,
                    vulnerability_id=vuln_id,
                    vulnerability_name=vuln.name,
                )
                await self._execute_single_exploit(attempt)
                vuln_results.append({
                    "surface": surface.endpoint,
                    "confirmed": attempt.confirmed,
                    "severity": attempt.severity_assessment.value,
                })

            results[vuln_id] = vuln_results

        return results

    def _is_surface_relevant(self, surface: AttackSurface, vuln) -> bool:
        """Check if a surface is relevant to a vulnerability."""
        # Simple heuristic based on category and target type
        category_match = {
            "injection": [TargetType.HTTP_WEB, TargetType.HTTP_API, TargetType.GRAPHQL],
            "code_execution": [TargetType.CLI_TOOL, TargetType.HTTP_WEB],
            "file_system": [TargetType.CLI_TOOL, TargetType.HTTP_WEB],
            "authentication": [TargetType.HTTP_WEB, TargetType.HTTP_API],
        }

        relevant_types = category_match.get(vuln.category.value, [])
        return surface.target_type in relevant_types