from typing import Optional, Any
from pydantic import BaseModel, Field
from enum import Enum


class ParameterLocation(str, Enum):
    QUERY = "query"
    BODY = "body"
    PATH = "path"
    HEADER = "header"
    COOKIE = "cookie"
    MULTIPART = "multipart"
    JSON = "json"


class ParameterType(str, Enum):
    TEXT = "text"
    IDENTITY = "identity"         # username, user, login, account
    CREDENTIAL = "credential"     # password, passwd, secret, token, api_key
    IDENTIFIER = "identifier"     # id, user_id, doc_id, order_id, num
    FILE = "file"                 # file, path, filename, document, upload
    URL = "url"                   # url, target, link, uri, fetch, endpoint
    HOSTNAME = "hostname"         # host, hostname, ip, domain, server
    EMAIL = "email"               # email, mail, recipient
    SEARCH = "search"             # q, query, search, keyword
    COMMENT = "comment"           # comment, message, note, feedback, review
    REDIRECT = "redirect"         # next, redirect, return, goto, dest, forward
    COMMAND = "command"           # cmd, exec, ping, run, command
    STATE_CHANGING = "state_changing"  # action, operation, do, delete, update
    UNKNOWN = "unknown"


def classify_parameter(name: str, input_type: str = "text", location: ParameterLocation = ParameterLocation.QUERY) -> ParameterType:
    """Intelligently classify a parameter based on its name, HTML input type, and location."""
    name_lower = name.lower().strip()
    
    if input_type == "password" or any(k in name_lower for k in ["pass", "pwd", "secret", "token", "auth_key", "bearer"]):
        return ParameterType.CREDENTIAL
        
    if input_type == "file" or location == ParameterLocation.MULTIPART or any(k in name_lower for k in ["file", "avatar", "doc", "upload", "attachment"]):
        return ParameterType.FILE
        
    if input_type == "email" or "email" in name_lower or "mail" in name_lower:
        return ParameterType.EMAIL
        
    if any(k in name_lower for k in ["user", "username", "login", "uname", "account", "author"]):
        return ParameterType.IDENTITY
        
    if any(k in name_lower for k in ["host", "hostname", "ip", "domain", "server", "target_ip"]):
        return ParameterType.HOSTNAME
        
    if any(k in name_lower for k in ["url", "uri", "fetch", "endpoint", "link", "target_url", "remote"]):
        return ParameterType.URL
        
    if any(k in name_lower for k in ["redirect", "next", "return", "returnto", "return_url", "goto", "dest", "destination", "redir"]):
        return ParameterType.REDIRECT
        
    if any(k in name_lower for k in ["cmd", "exec", "ping", "command", "run"]):
        return ParameterType.COMMAND
        
    if any(k in name_lower for k in ["id", "uid", "user_id", "order_id", "item_id", "num", "idx", "pk"]):
        return ParameterType.IDENTIFIER
        
    if any(k in name_lower for k in ["q", "query", "search", "keyword", "filter", "find"]):
        return ParameterType.SEARCH
        
    if any(k in name_lower for k in ["comment", "message", "text", "body", "desc", "description", "review", "note", "content"]):
        return ParameterType.COMMENT
        
    return ParameterType.TEXT


class Parameter(BaseModel):
    name: str
    location: ParameterLocation = ParameterLocation.QUERY
    param_type: ParameterType = ParameterType.TEXT
    default_value: Optional[str] = ""
    is_required: bool = False
    html_type: str = "text"


class Endpoint(BaseModel):
    url: str
    method: str = "GET"  # GET, POST, PUT, DELETE
    parameters: list[Parameter] = Field(default_factory=list)
    content_type: str = "application/x-www-form-urlencoded"
    is_state_changing: bool = False
    auth_required: bool = False
    path: str = ""
    source: str = "crawler"  # crawler, form, api, dynamic

    def get_parameter(self, name: str) -> Optional[Parameter]:
        for p in self.parameters:
            if p.name.lower() == name.lower():
                return p
        return None

    def has_parameter_type(self, param_type: ParameterType) -> bool:
        return any(p.param_type == param_type for p in self.parameters)

    def get_parameters_by_type(self, param_type: ParameterType) -> list[Parameter]:
        return [p for p in self.parameters if p.param_type == param_type]
