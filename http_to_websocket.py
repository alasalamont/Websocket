#!/usr/bin/env python3
"""
WebSocket Penetration Testing Tool
A script that creates an HTTP/HTTPS attacker site and WebSocket attacker socket
to test WebSocket vulnerabilities including SQLi, XSS, and other injection attacks.
"""

import asyncio
import json
import ssl
import time
import threading
import queue
import base64
import secrets
import signal
import sys
from datetime import datetime
from urllib.parse import parse_qs, urlparse
import websockets
import aiohttp
from http.server import HTTPServer, BaseHTTPRequestHandler
import argparse
import os
import logging

# Color support
class Colors:
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    MAGENTA = '\033[95m'
    CYAN = '\033[96m'
    WHITE = '\033[97m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'
    END = '\033[0m'
    
    @staticmethod
    def colored(text, color):
        return f"{color}{text}{Colors.END}"
    
    @staticmethod
    def success(text):
        return Colors.colored(text, Colors.GREEN)
    
    @staticmethod
    def error(text):
        return Colors.colored(text, Colors.RED)
    
    @staticmethod
    def warning(text):
        return Colors.colored(text, Colors.YELLOW)
    
    @staticmethod
    def info(text):
        return Colors.colored(text, Colors.CYAN)
    
    @staticmethod
    def highlight(text):
        return Colors.colored(text, Colors.BOLD + Colors.MAGENTA)

# Disable all logging
logging.disable(logging.CRITICAL)

# =============================================================================
# SIGNAL HANDLING AND CLEANUP
# =============================================================================

def signal_handler(signum, frame):
    """Handle Ctrl+C gracefully"""
    global shutdown_requested
    print("\n\n🛑 SHUTDOWN REQUESTED")
    print("🔄 Closing connections...")
    shutdown_requested = True
    
    # Close WebSocket connections
    if attacker_socket:
        try:
            asyncio.run(attacker_socket.close())
        except:
            pass
    
    # Close HTTP server
    if http_server:
        try:
            http_server.shutdown()
        except:
            pass
    
    print("✅ Cleanup completed")
    sys.exit(0)

def setup_signal_handlers():
    """Setup signal handlers for graceful shutdown"""
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

# =============================================================================
# CONFIGURATION SECTION
# =============================================================================

# Target WebSocket Configuration
target_ws_url = "ws://94.237.48.51:56847/dbconnector"                    # specify target-websocket
attacker_domain = "0.0.0.0"          # can accept real domain http/https:// or IP
attacker_port = "1234"               # if attacker_domain is `https` then default port will be `443`
use_ssl = False                      # when `True` then user needs to specify value of `cert_directory`, if false then ignore `cert_directory`
cert_directory = ""                  # location containing ca.cer, domain.cer, domain.key, script will automatically combine these certs to setup SSL/TLS. Only works when `use_ssl` = True

# Custom Headers Configuration
# Some web-socket servers require client must send custom headers to connect
# For example, the header must contain the Cookie header
# when `enable_custom_headers = True` then user needs to specify value of `custom_headers` + `target_http_url`
# when `enable_custom_headers = False` then ignore `custom_headers` + `target_http_url`
enable_custom_headers = True   
target_http_url = "http://94.237.48.51:56847/dbconnector"      
custom_headers = {
    #"Cookie": "session=YOUR_SESSION_COOKIE_HERE",
    "X-Forwarded-For": "8.8.8.8",          # Spoof IP address
    "X-Real-IP": "8.8.8.8",                # Alternative IP spoofing
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"  # Custom User-Agent
}

# Init Message Configuration
init_mes = False

# Payload Pattern Configuration
payload_pattern = '{"username":"FUZZ"}'

# Response Monitor Configuration
monitor_response = True                     # True: Target sends responses, False: Target only receives (no responses)
response_capture = "all"                    # Number of responses to capture (only when monitor_response = True)
response_skip_capture = []                  # When response_capture = 1, then cannot use response_skip_capture
additional_wait_time = 2.0                  # Additional wait time (seconds) to capture multiple responses after first response

# Socket Management Strategy Configuration
socket_strategy = "hybrid"                  # "reuse" | "new" | "hybrid"
max_payloads_per_socket = 10               # Maximum payloads per socket (only applies to "hybrid" strategy)
reconnect_on_error = True                  # Automatically reconnect when connection error occurs
socket_health_check = True                 # Check socket health before each payload (only applies to "hybrid" strategy)

# =============================================================================
# UTILITY FUNCTIONS
# =============================================================================

def generate_websocket_key():
    """Generate WebSocket key for handshake"""
    return base64.b64encode(secrets.token_bytes(16)).decode('ascii')

# =============================================================================
# GLOBAL VARIABLES
# =============================================================================

attacker_socket = None
target_socket = None
main_loop = None
processing_header_displayed = False
http_server = None                          # Track HTTP server instance
shutdown_requested = False                  # Track shutdown state

# Socket Management Variables
payload_count = 0                           # Track number of payloads sent on current socket
socket_creation_time = 0                    # Track when current socket was created

# =============================================================================
# SSL/TLS CERTIFICATE HANDLING
# =============================================================================

def load_ssl_context():
    """Load SSL context from certificate directory"""
    if not use_ssl or not cert_directory:
        return None
    
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        
        cert_path = os.path.join(cert_directory, 'domain.cer')
        key_path = os.path.join(cert_directory, 'domain.key')
        
        if os.path.exists(cert_path) and os.path.exists(key_path):
            context.load_cert_chain(cert_path, key_path)
            return context
        else:
            return None
            
    except Exception as e:
        return None

# =============================================================================
# WEB SOCKET CLIENT (ATTACKER SOCKET)
# =============================================================================

class RateLimiter:
    """Rate limiter for controlling request frequency"""
    def __init__(self, max_requests_per_second=10):
        self.interval = 1.0 / max_requests_per_second
        self.last_request = 0
        self.lock = asyncio.Lock()
    
    async def wait(self):
        async with self.lock:
            now = time.time()
            time_since_last = now - self.last_request
            if time_since_last < self.interval:
                await asyncio.sleep(self.interval - time_since_last)
            self.last_request = time.time()

class WebSocketClient:
    def __init__(self):
        self.websocket = None
        self.connected = False
        self.pending_requests = {}  # {request_id: {"event": asyncio.Event(), "response": None, "send_time": float}}
        self.request_counter = 0
        self.request_lock = asyncio.Lock()
        self.rate_limiter = RateLimiter(max_requests_per_second=20)  # Allow up to 20 requests per second
        self.payload_count = 0  # Track payloads sent on this socket
        self.socket_creation_time = 0  # Track when this socket was created
    
    async def should_create_new_socket(self):
        """Determine if a new socket should be created based on strategy"""
        global payload_count, socket_creation_time
        
        if socket_strategy == "new":
            return True
        elif socket_strategy == "reuse":
            return False
        elif socket_strategy == "hybrid":
            # Check if we've exceeded max payloads per socket
            if payload_count >= max_payloads_per_socket:
                print(f"🔄 Max payloads per socket reached ({max_payloads_per_socket}), creating new socket")
                return True
            
            # Check if socket is too old (optional health check)
            if socket_health_check and socket_creation_time > 0:
                current_time = time.time()
                if current_time - socket_creation_time > 300:  # 5 minutes
                    print(f"🔄 Socket is too old, creating new socket")
                    return True
            
            return False
        
        return False
    
    async def create_new_socket(self):
        """Create a new socket connection"""
        global payload_count, socket_creation_time
        
        print(f"🔄 Creating new socket connection...")
        
        # Close existing connection
        if self.websocket:
            await self.close()
        
        # Reset counters
        self.payload_count = 0
        self.socket_creation_time = time.time()
        payload_count = 0
        socket_creation_time = time.time()
        
        # Create new connection
        return await self.connect_to_target()
    
    async def check_socket_health(self):
        """Check if current socket is healthy"""
        if not self.connected or not self.websocket:
            return False
        
        try:
            # Try to ping the socket (if supported)
            if hasattr(self.websocket, 'ping'):
                await asyncio.wait_for(self.websocket.ping(), timeout=5)
            return True
        except Exception as e:
            print(f"⚠️ Socket health check failed: {e}")
            return False
        
    async def connect_to_target(self):
        """Connect to target WebSocket with custom headers via HTTP handshake"""
        global target_socket
        
        if not target_ws_url:
            return False
            
        try:
            # Parse WebSocket URL
            parsed_url = urlparse(target_ws_url)
            host = parsed_url.hostname
            port = parsed_url.port or (443 if parsed_url.scheme == 'wss' else 80)
            path = parsed_url.path or '/'
            scheme = parsed_url.scheme
            
            # Step 1: Create WebSocket connection with custom headers
            if enable_custom_headers and target_http_url:
                print(f"🌐 Connecting to WebSocket with custom headers")
                print(f"🔧 Custom headers: {custom_headers}")
                
                # Create WebSocket connection with custom headers
                self.websocket = await websockets.connect(
                    target_ws_url,
                    additional_headers=custom_headers
                )
                print(f"✅ WebSocket connection established with custom headers!")
            else:
                print(f"🌐 Connecting to WebSocket without custom headers")
                self.websocket = await websockets.connect(target_ws_url)
            
            self.connected = True
            target_socket = self.websocket
            
            # Update socket creation time and reset payload count
            self.socket_creation_time = time.time()
            self.payload_count = 0
            
            # Step 3: Send initial message if configured
            if init_mes is not False:
                print(f"📤 Sending init message: {init_mes}")
                await self.websocket.send(init_mes)
                
            # Start listening for responses only if monitor_response is True
            if monitor_response:
                asyncio.create_task(self.listen_for_responses())
                
            return True
            
        except Exception as e:
            print(f"❌ Connection failed: {e}")
            self.connected = False
            return False
    
    async def send_and_wait_response(self, message, timeout=60):
        """Send message and wait for response with request ID tracking"""
        global payload_count, socket_creation_time
        
        # Check if we need to create a new socket based on strategy
        if await self.should_create_new_socket():
            success = await self.create_new_socket()
            if not success:
                return None, 0
        
        # Check socket health if enabled
        if socket_health_check and not await self.check_socket_health():
            if reconnect_on_error:
                print(f"🔄 Socket unhealthy, attempting to reconnect...")
                success = await self.create_new_socket()
                if not success:
                    return None, 0
            else:
                return None, 0
        
        if not self.connected or not self.websocket:
            return None, 0
            
        try:
            # Rate limiting
            await self.rate_limiter.wait()
            
            # Generate unique request ID
            async with self.request_lock:
                request_id = self.request_counter
                self.request_counter += 1
                
                # Create event for this specific request
                event = asyncio.Event()
                send_time = time.time()
                self.pending_requests[request_id] = {
                    "event": event,
                    "response": None,
                    "send_time": send_time
                }
            
            # Print payload info
            print(f"➡️ PAYLOAD ID {request_id}: {message}")
            
            # Increment payload count
            self.payload_count += 1
            payload_count += 1
            
            # Send message with request ID (if target supports it) or without
            # For now, we'll send the original message and rely on response order
            await self.websocket.send(message)
            
            # If monitor_response is False, just confirm payload sent and return
            if not monitor_response:
                print(f"✅ PAYLOAD ID {request_id}: Sent successfully")
                print()
                print()
                return "sent", 0
            
            # Only wait for response if monitor_response is True
            try:
                # Wait for at least one response
                await asyncio.wait_for(event.wait(), timeout=timeout)
                
                # After getting first response, wait a bit more for additional responses
                # This gives time for multiple responses to come in
                await asyncio.sleep(additional_wait_time)
                
                # Get all responses for this request
                request_data = self.pending_requests.get(request_id)
                if request_data and "responses" in request_data and request_data["responses"]:
                    responses = request_data["responses"]
                    receive_time = time.time()
                    response_time = receive_time - send_time
                    
                    # Print timeout info
                    print(f"⏰ TIMEOUT: {response_time:.3f}s")
                    print()
                    print()
                    
                    # Clean up
                    async with self.request_lock:
                        if request_id in self.pending_requests:
                            del self.pending_requests[request_id]
                    
                    return responses, response_time
                else:
                    return None, 0
                    
            except asyncio.TimeoutError:
                # Print timeout info
                print(f"⇇ RESPONSE ID {request_id}: No response")
                print(f"⏰ TIMEOUT ID {request_id}: No response within {timeout}s")
                print()
                print()
                
                # Clean up timeout request
                async with self.request_lock:
                    if request_id in self.pending_requests:
                        del self.pending_requests[request_id]
                
                return None, 0
                
        except Exception as e:
            # Handle connection errors
            if reconnect_on_error and "Connection" in str(e):
                print(f"🔄 Connection error detected: {e}")
                print(f"🔄 Attempting to reconnect...")
                success = await self.create_new_socket()
                if success:
                    print(f"✅ Reconnected successfully")
                    # Retry the payload after reconnection
                    return await self.send_and_wait_response(message, timeout)
                else:
                    print(f"❌ Reconnection failed")
            return None, 0
    
    async def listen_for_responses(self):
        """Continuously listen for responses from target WebSocket"""
        while self.connected and self.websocket:
            try:
                message = await self.websocket.recv()
                if message:
                    # Find the oldest pending request and add this response to it
                    # This assumes responses come back in the same order as requests
                    async with self.request_lock:
                        if self.pending_requests:
                            # Get the oldest pending request (lowest ID)
                            oldest_request_id = min(self.pending_requests.keys())
                            request_data = self.pending_requests[oldest_request_id]
                            
                            # Initialize responses list if not exists
                            if "responses" not in request_data:
                                request_data["responses"] = []
                            
                            # Add response to the list
                            request_data["responses"].append(message)
                            
                            # Print each response immediately
                            print(f"⇇ RESPONSE ID {oldest_request_id}: {message}")
                            
                            # If this is the first response, set the event to indicate we got at least one response
                            if len(request_data["responses"]) == 1:
                                request_data["event"].set()
                            
            except Exception as e:
                if self.connected:
                    pass
                break
    
    async def cleanup_old_requests(self):
        """Clean up old pending requests that have timed out"""
        current_time = time.time()
        timeout_threshold = 120  # Clean up requests older than 2 minutes
        
        async with self.request_lock:
            old_requests = []
            for request_id, request_data in self.pending_requests.items():
                if current_time - request_data["send_time"] > timeout_threshold:
                    old_requests.append(request_id)
            
            for request_id in old_requests:
                del self.pending_requests[request_id]
    
    async def close(self):
        """Close WebSocket connection"""
        self.connected = False
        if self.websocket:
            await self.websocket.close()

# =============================================================================
# HTTP SERVER (ATTACKER SITE)
# =============================================================================

class AttackerHTTPHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        """Handle GET requests"""
        if self.path.startswith('/send_raw'):
            self.handle_send_raw_get()
        else:
            self.send_error(404, "Not Found")
    
    def do_POST(self):
        """Handle POST requests"""
        if self.path == '/send_raw':
            self.handle_send_raw_post()
        else:
            self.send_error(404, "Not Found")
    
    def handle_send_raw_get(self):
        """Handle GET /send_raw?payload=FUZZ"""
        try:
            parsed_url = urlparse(self.path)
            query_params = parse_qs(parsed_url.query)
            
            if 'payload' not in query_params:
                self.send_error(400, "Missing payload parameter")
                return
            
            payload = query_params['payload'][0]
            self.process_payload(payload)
            
        except Exception as e:
            self.send_error(500, "Internal Server Error")
    
    def handle_send_raw_post(self):
        """Handle POST /send_raw with payload=FUZZ in body"""
        try:
            content_length = int(self.headers.get('Content-Length', 0))
            post_data = self.rfile.read(content_length)
            form_data = parse_qs(post_data.decode('utf-8'))
            
            if 'payload' not in form_data:
                self.send_error(400, "Missing payload parameter")
                return
            
            payload = form_data['payload'][0]
            self.process_payload(payload)
            
        except Exception as e:
            self.send_error(500, "Internal Server Error")
    
    def process_payload(self, payload):
        """Process payload and send to target WebSocket with concurrent support"""
        global processing_header_displayed, shutdown_requested
        
        # Check if shutdown was requested
        if shutdown_requested:
            self.send_error(503, "Service shutting down")
            return
        
        try:
            # Escape quotes in JSON payloads
            if payload_pattern and 'FUZZ' in payload_pattern:
                if payload_pattern.strip().startswith('{') and payload_pattern.strip().endswith('}'):
                    escaped_payload = payload.replace('"', '\\"')
                    final_message = payload_pattern.replace('FUZZ', escaped_payload)
                else:
                    final_message = payload_pattern.replace('FUZZ', payload)
            else:
                final_message = payload
            
            # Only display header once
            global processing_header_displayed
            if not processing_header_displayed:
                print("=" * 45)
                print("🔍 PROCESSING NEW PAYLOAD VIA ATTACKER-SITE")
                print("=" * 45)
                processing_header_displayed = True
            
            # Send message and wait for response with concurrent support
            if main_loop and attacker_socket and attacker_socket.connected and not shutdown_requested:
                try:
                    future = asyncio.run_coroutine_threadsafe(
                        attacker_socket.send_and_wait_response(final_message, timeout=60), 
                        main_loop
                    )
                    response, response_time = future.result()
                    
                    # Display response
                    self.display_response(response, response_time)
                except asyncio.CancelledError:
                    # Handle cancellation gracefully
                    if not shutdown_requested:
                        self.send_error(500, "Request cancelled")
                except Exception as e:
                    if not shutdown_requested:
                        self.send_error(500, f"WebSocket error: {str(e)}")
            else:
                if not shutdown_requested:
                    self.send_error(500, "WebSocket not connected")
            
        except Exception as e:
            if not shutdown_requested:
                self.send_error(500, "Internal Server Error")
    
    def display_response(self, responses, response_time):
        """Display captured responses"""
        try:
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            
            # Handle both single response and multiple responses
            if isinstance(responses, list):
                response_count = len(responses)
                response_text = "\n".join([f"Response {i+1}: {resp}" for i, resp in enumerate(responses)])
            else:
                response_count = 1 if responses else 0
                response_text = str(responses) if responses else "No response captured"
            
            html = f"""
<!DOCTYPE html>
<html>
<head>
    <title>WebSocket Pentest Tool - Response</title>
    <meta charset="UTF-8">
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; background-color: #f0f0f0; }}
        .container {{ max-width: 1200px; margin: 0 auto; background-color: white; padding: 20px; border-radius: 5px; box-shadow: 0 2px 5px rgba(0,0,0,0.1); }}
        .header {{ background-color: #333; color: white; padding: 10px; margin: -20px -20px 20px -20px; border-radius: 5px 5px 0 0; }}
        .response-box {{ border: 1px solid #ddd; padding: 15px; margin: 10px 0; background-color: #f9f9f9; }}
        .timestamp {{ color: #666; font-size: 0.9em; }}
        .response-time {{ color: #007bff; font-weight: bold; }}
        .response-count {{ color: #28a745; font-weight: bold; }}
        pre {{ white-space: pre-wrap; word-wrap: break-word; background-color: #f8f8f8; padding: 10px; border: 1px solid #e0e0e0; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>WebSocket Penetration Testing Tool</h1>
            <div class="timestamp">Timestamp: {timestamp}</div>
            <div class="response-time">Response Time: {response_time:.3f} seconds</div>
            <div class="response-count">Responses Captured: {response_count}</div>
        </div>
        
        <h2>Target WebSocket URL:</h2>
        <div class="response-box">
            <code>{target_ws_url}</code>
        </div>
        
        <h2>Captured Response(s):</h2>
        <div class="response-box">
            <pre>{response_text}</pre>
        </div>
            
        <h2>Usage:</h2>
        <div class="response-box">
            <p><strong>GET:</strong> <code>/send_raw?payload=YOUR_PAYLOAD_HERE</code></p>
            <p><strong>POST:</strong> <code>/send_raw</code> with <code>payload=YOUR_PAYLOAD_HERE</code> in body</p>
        </div>
    </div>
</body>
</html>
"""
            
            self.send_response(200)
            self.send_header('Content-type', 'text/html')
            self.send_header('Content-Length', str(len(html.encode('utf-8'))))
            self.end_headers()
            self.wfile.write(html.encode('utf-8'))
            
        except Exception as e:
            self.send_error(500, "Internal Server Error")
    
    def log_message(self, format, *args):
        """Override to reduce HTTP server logging"""
        pass  # Disable HTTP server logging

# =============================================================================
# MAIN FUNCTIONS
# =============================================================================

async def cleanup_task():
    """Background task to cleanup old requests"""
    global shutdown_requested
    
    while not shutdown_requested:
        try:
            await asyncio.sleep(30)  # Run cleanup every 30 seconds
            if attacker_socket and attacker_socket.connected and not shutdown_requested:
                await attacker_socket.cleanup_old_requests()
        except Exception as e:
            if not shutdown_requested:
                pass

async def test_target_connection():
    """Test target WebSocket connection with retry logic"""
    print("🔌 TESTING TARGET CONNECTION...")
    
    for attempt in range(1, 4):  # 3 attempts
        print(f"   Attempt {attempt}/3: Connecting to {target_ws_url}")
        
        try:
            # Test WebSocket connection with custom headers
            if enable_custom_headers and target_http_url:
                print(f"   🌐 Testing WebSocket connection with custom headers")
                
                # Test WebSocket connection with custom headers
                test_websocket = await websockets.connect(
                    target_ws_url,
                    additional_headers=custom_headers
                )
                await test_websocket.close()
                print(f"   ✅ WebSocket connection with custom headers successful!")
            else:
                # Test WebSocket connection without custom headers
                test_websocket = await websockets.connect(target_ws_url)
                await test_websocket.close()
            
            print(f"   ✅ Target is alive! (Attempt {attempt})")
            return True
        except Exception as e:
            print(f"   ❌ Failed (Attempt {attempt}): {e}")
            if attempt < 3:
                print(f"   ⏳ Retrying in 3 seconds...")
                await asyncio.sleep(3)
    
    print()
    print("❌ TARGET CONNECTION FAILED")
    print("   Please check:")
    print("   • Target WebSocket URL is correct")
    print("   • Check CONFIGURATION section in the script")
    print("   • Network connectivity")
    print("   • Firewall settings")
    return False

async def start_websocket_client():
    """Start WebSocket client connection to target"""
    global attacker_socket, shutdown_requested
    
    # Start cleanup task only if monitoring responses
    if monitor_response:
        asyncio.create_task(cleanup_task())
    
    while not shutdown_requested:
        if not attacker_socket.connected:
            success = await attacker_socket.connect_to_target()
            if not success:
                await asyncio.sleep(5)
                continue
        else:
            try:
                await asyncio.sleep(1)
            except Exception as e:
                attacker_socket.connected = False

def start_http_server():
    """Start HTTP server"""
    global http_server
    
    try:
        server_address = (attacker_domain, int(attacker_port))
        
        if use_ssl:
            ssl_context = load_ssl_context()
            if ssl_context:
                http_server = HTTPServer(server_address, AttackerHTTPHandler)
                http_server.socket = ssl_context.wrap_socket(http_server.socket, server_side=True)
                print(Colors.success(f"🔒 Starting HTTPS server on {attacker_domain}:{attacker_port}"))
            else:
                print(Colors.warning("⚠️  SSL context could not be loaded. Starting HTTP server instead."))
                http_server = HTTPServer(server_address, AttackerHTTPHandler)
                print(Colors.success(f"🌐 Starting HTTP server on {attacker_domain}:{attacker_port}"))
        else:
            http_server = HTTPServer(server_address, AttackerHTTPHandler)
            print(Colors.success(f"🌐 Starting HTTP server on {attacker_domain}:{attacker_port}"))
        
        print(Colors.success("🎯 ATTACKER SITE & SOCKET READY"))
        print(f"🌐 Site: {'https' if use_ssl else 'http'}://{attacker_domain}:{attacker_port}")
        print(f"🔌 Socket: ws://{attacker_domain}:{attacker_port}")
        print("📡 Endpoints:")
        print("   GET: /send_raw?payload=FUZZ")
        print("   POST: /send_raw - body payload=FUZZ")
        print()
        
        # Serve with shutdown check
        while not shutdown_requested:
            try:
                http_server.handle_request()
            except Exception:
                if not shutdown_requested:
                    break
        
    except Exception as e:
        if not shutdown_requested:
            pass

async def main():
    """Main function"""
    global main_loop, attacker_socket
    
    # Setup signal handlers for graceful shutdown
    setup_signal_handlers()
    
    # Set the main event loop for use in HTTP handler
    main_loop = asyncio.get_event_loop()
    
    print("=" * 37)
    print("🚀 WEBSOCKET PENETRATION TESTING TOOL")
    print("=" * 37)
    print()
    print("🔄 WORKFLOW:")
    print("   Send: Attacker-site (HTML) → Attacker-socket → Target-socket")
    print("   Response: Target-socket → Attacker-socket → Attacker-site (HTML)")
    print()
    print("📋 CONFIGURATION")
    print(f"   Target-socket: {target_ws_url}")
    if enable_custom_headers and target_http_url:
        print(f"   Target-http: {target_http_url}")
    
    # Display attacker-site URL
    if use_ssl:
        print(f"   Attacker-site: https://{attacker_domain}:{attacker_port}")
    else:
        print(f"   Attacker-site: http://{attacker_domain}:{attacker_port}")
    
    # Display attacker-socket URL
    if use_ssl:
        print(f"   Attacker-socket: wss://{attacker_domain}:{attacker_port}")
    else:
        print(f"   Attacker-socket: ws://{attacker_domain}:{attacker_port}")
    
    print(f"   Monitor Response: {'Yes' if monitor_response else 'No'}")
    print(f"   Payload Pattern: {payload_pattern}")
    if monitor_response:
        print(f"   Additional Wait Time: {additional_wait_time}s")
    print(f"   Custom Headers: {'Enabled' if enable_custom_headers else 'Disabled'}")
    if enable_custom_headers:
        print("   CUSTOM HEADERS:")
        for header, value in custom_headers.items():
            print(f"   {header}: {value}")
    print(f"   Socket Strategy: {socket_strategy.upper()}")
    if socket_strategy == "hybrid":
        print(f"   Max Payloads/Socket: {max_payloads_per_socket}")
        print(f"   Reconnect on Error: {'Yes' if reconnect_on_error else 'No'}")
        print(f"   Socket Health Check: {'Yes' if socket_health_check else 'No'}")
    print()
    print("   ENDPOINT via Attacker-site")
    print("   GET: /send_raw?payload=FUZZ")
    print("   POST: /send_raw - body payload=FUZZ")
    print()
    
    # Initialize WebSocket client first
    attacker_socket = WebSocketClient()
    
    # Initialize socket management variables
    global payload_count, socket_creation_time
    payload_count = 0
    socket_creation_time = 0
    
    # Start HTTP server in a separate thread
    http_thread = threading.Thread(target=start_http_server, daemon=True)
    http_thread.start()
    
    # Wait a moment for HTTP server to start
    await asyncio.sleep(1)
    print("🌐 HTTP server started and ready to accept requests")
    
    # Test target connection
    target_alive = await test_target_connection()
    if not target_alive:
        print()
        print(Colors.error("❌ Cannot proceed without target connection"))
        return
    
    print()
    
    # Display processing header immediately after target connection success
    print("=" * 45)
    print("🔍 PROCESSING NEW PAYLOAD VIA ATTACKER-SITE")
    print("=" * 45)
    processing_header_displayed = True
    
    # Start WebSocket client
    try:
        await start_websocket_client()
    except Exception as e:
        if not shutdown_requested:
            pass

async def cleanup_all():
    """Cleanup all resources"""
    global attacker_socket, http_server
    
    print("\n🔄 Cleaning up resources...")
    
    # Close WebSocket connections
    if attacker_socket:
        try:
            await attacker_socket.close()
        except:
            pass
    
    # Close HTTP server
    if http_server:
        try:
            http_server.shutdown()
        except:
            pass
    
    print("✅ Cleanup completed")

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n\n🛑 SHUTDOWN REQUESTED")
        asyncio.run(cleanup_all())
    except Exception as e:
        if not shutdown_requested:
            asyncio.run(cleanup_all())
