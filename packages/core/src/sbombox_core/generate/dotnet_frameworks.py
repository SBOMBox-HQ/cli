"""The packages each .NET framework already contains.

A project built with the .NET 10 SDK or later leaves a package out when the
framework has it in the same version or a newer one. Taken from what the .NET
11 SDK writes to ``project.assets.json`` (``packagesToPrune``).
"""

from __future__ import annotations

import re

__all__ = ["framework_version"]

#: Name = major and minor version in .NET Core 3.1, then ``/major:version`` from where it changes.
#: ``own`` is the framework's own version and ``-`` means it is not in there.
_BASE = """
Microsoft.CSharp=4.7 Microsoft.Extensions.Caching.Abstractions=-/11:own
Microsoft.Extensions.Configuration.Abstractions=-/11:own
Microsoft.Extensions.DependencyInjection.Abstractions=-/11:own Microsoft.Extensions.Diagnostics.Abstractions=-/11:own
Microsoft.Extensions.FileProviders.Abstractions=-/11:own Microsoft.Extensions.Hosting.Abstractions=-/11:own
Microsoft.Extensions.Logging.Abstractions=-/11:own Microsoft.Extensions.Options=-/11:own
Microsoft.Extensions.Primitives=-/11:own Microsoft.NETCore.App=-/11:2.2 Microsoft.NETCore.DotNetHost=-/11:8.0
Microsoft.NETCore.DotNetHostPolicy=-/11:8.0 Microsoft.NETCore.DotNetHostResolver=-/11:8.0
Microsoft.NETCore.Jit=-/11:2.0 Microsoft.NETCore.Platforms=-/11:7.0 Microsoft.NETCore.Runtime.CoreCLR=-/11:2.0
Microsoft.NETCore.Targets=-/11:5.0 Microsoft.NETCore.Windows.ApiSets=-/11:1.0 Microsoft.VisualBasic=10.3/9:10.4
Microsoft.Win32.Primitives=4.3 Microsoft.Win32.Registry=4.7/5:own/6:5.0 NETStandard.Library=-/11:2.0
System.AppContext=4.3 System.Buffers=4.6/9:5.0 System.Collections=4.3 System.Collections.Concurrent=4.3
System.Collections.Immutable=1.7/5:own System.Collections.NonGeneric=4.3 System.Collections.Specialized=4.3
System.ComponentModel=4.3 System.ComponentModel.Annotations=4.7/5:own/6:5.0/10:4.3/11:5.0
System.ComponentModel.EventBasedAsync=4.3 System.ComponentModel.Primitives=4.3 System.ComponentModel.TypeConverter=4.3
System.Console=4.3 System.Data.Common=4.3 System.Data.DataSetExtensions=4.5/10:4.4/11:4.5
System.Diagnostics.Contracts=4.3 System.Diagnostics.Debug=4.3 System.Diagnostics.DiagnosticSource=4.7/5:own
System.Diagnostics.FileVersionInfo=4.3 System.Diagnostics.Process=4.3 System.Diagnostics.StackTrace=4.3
System.Diagnostics.TextWriterTraceListener=4.3 System.Diagnostics.Tools=4.3 System.Diagnostics.TraceSource=4.3
System.Diagnostics.Tracing=4.3 System.Drawing.Primitives=4.3 System.Dynamic.Runtime=4.3 System.Formats.Asn1=-/5:own
System.Formats.Tar=-/9:own System.Globalization=4.3 System.Globalization.Calendars=4.3
System.Globalization.Extensions=4.3 System.IO=4.3 System.IO.Compression=4.3 System.IO.Compression.ZipFile=4.3
System.IO.FileSystem=4.3 System.IO.FileSystem.AccessControl=4.7/5:own/6:5.0/10:4.4/11:5.0
System.IO.FileSystem.DriveInfo=4.3 System.IO.FileSystem.Primitives=4.3 System.IO.FileSystem.Watcher=4.3
System.IO.IsolatedStorage=4.3 System.IO.MemoryMappedFiles=4.3 System.IO.Pipelines=-/9:own System.IO.Pipes=4.3
System.IO.Pipes.AccessControl=4.6/10:5.0 System.IO.UnmanagedMemoryStream=4.3 System.Linq=4.3
System.Linq.AsyncEnumerable=-/10:own System.Linq.Expressions=4.3 System.Linq.Parallel=4.3 System.Linq.Queryable=4.3
System.Memory=4.6/9:5.0 System.Net.Http=4.3 System.Net.Http.Json=-/5:own System.Net.NameResolution=4.3
System.Net.NetworkInformation=4.3 System.Net.Ping=4.3 System.Net.Primitives=4.3 System.Net.Requests=4.3
System.Net.Security=4.3 System.Net.ServerSentEvents=-/10:own System.Net.Sockets=4.3 System.Net.WebHeaderCollection=4.3
System.Net.WebSockets=4.3 System.Net.WebSockets.Client=4.3 System.Numerics.Vectors=4.6/9:5.0 System.ObjectModel=4.3
System.Private.DataContractSerialization=4.3 System.Private.Uri=4.3 System.Reflection=4.3
System.Reflection.DispatchProxy=4.8/9:6.0 System.Reflection.Emit=4.7 System.Reflection.Emit.ILGeneration=4.7
System.Reflection.Emit.Lightweight=4.7 System.Reflection.Extensions=4.3 System.Reflection.Metadata=1.8/5:own
System.Reflection.Primitives=4.3 System.Reflection.TypeExtensions=4.7/10:4.3/11:4.7 System.Resources.Reader=4.3
System.Resources.ResourceManager=4.3 System.Resources.Writer=4.3 System.Runtime=4.3
System.Runtime.CompilerServices.Unsafe=4.7/5:own/6:6.1/9:7.0 System.Runtime.CompilerServices.VisualC=4.3
System.Runtime.Extensions=4.3 System.Runtime.Handles=4.3 System.Runtime.InteropServices=4.3
System.Runtime.InteropServices.RuntimeInformation=4.3 System.Runtime.InteropServices.WindowsRuntime=4.3/5:-
System.Runtime.Loader=4.3 System.Runtime.Numerics=4.3 System.Runtime.Serialization.Formatters=4.3
System.Runtime.Serialization.Json=4.3 System.Runtime.Serialization.Primitives=4.3 System.Runtime.Serialization.Xml=4.3
System.Runtime.WindowsRuntime=4.7/5:- System.Runtime.WindowsRuntime.UI.Xaml=4.7/5:-
System.Security.AccessControl=4.7/5:own/7:6.0 System.Security.Claims=4.3 System.Security.Cryptography.Algorithms=4.3
System.Security.Cryptography.Cng=4.6/10:5.0 System.Security.Cryptography.Csp=4.3
System.Security.Cryptography.Encoding=4.3 System.Security.Cryptography.OpenSsl=4.7/5:own/6:5.0
System.Security.Cryptography.Primitives=4.3 System.Security.Cryptography.X509Certificates=4.3
System.Security.Principal=4.3 System.Security.Principal.Windows=4.7/5:own/6:5.0 System.Security.SecureString=4.3
System.Text.Encoding=4.3 System.Text.Encoding.CodePages=4.7/5:own System.Text.Encoding.Extensions=4.3
System.Text.Encodings.Web=4.7/5:own System.Text.Json=4.7/5:own System.Text.RegularExpressions=4.3 System.Threading=4.3
System.Threading.AccessControl=-/10:own System.Threading.Channels=4.7/5:own System.Threading.Overlapped=4.3
System.Threading.Tasks=4.3 System.Threading.Tasks.Dataflow=4.11/5:own System.Threading.Tasks.Extensions=4.6/9:5.0
System.Threading.Tasks.Parallel=4.3 System.Threading.Thread=4.3 System.Threading.ThreadPool=4.3
System.Threading.Timer=4.3 System.ValueTuple=4.6/10:4.5/11:4.6 System.Xml.ReaderWriter=4.3 System.Xml.XDocument=4.3
System.Xml.XmlDocument=4.3 System.Xml.XmlSerializer=4.3 System.Xml.XPath=4.3 System.Xml.XPath.XDocument=4.3/9:5.0
"""
#: What ASP.NET Core's shared framework adds.
_WEB = """
Microsoft.AspNetCore=own Microsoft.AspNetCore.Antiforgery=own Microsoft.AspNetCore.App=-/10:own
Microsoft.AspNetCore.Authentication=own Microsoft.AspNetCore.Authentication.Abstractions=own
Microsoft.AspNetCore.Authentication.BearerToken=-/8:own Microsoft.AspNetCore.Authentication.Cookies=own
Microsoft.AspNetCore.Authentication.Core=own Microsoft.AspNetCore.Authentication.OAuth=own
Microsoft.AspNetCore.Authorization=own Microsoft.AspNetCore.Authorization.Policy=own
Microsoft.AspNetCore.Components=own Microsoft.AspNetCore.Components.Authorization=own
Microsoft.AspNetCore.Components.Endpoints=-/8:own Microsoft.AspNetCore.Components.Forms=own
Microsoft.AspNetCore.Components.Server=own Microsoft.AspNetCore.Components.Web=own
Microsoft.AspNetCore.Connections.Abstractions=own Microsoft.AspNetCore.CookiePolicy=own Microsoft.AspNetCore.Cors=own
Microsoft.AspNetCore.Cryptography.Internal=own Microsoft.AspNetCore.Cryptography.KeyDerivation=own
Microsoft.AspNetCore.DataProtection=own Microsoft.AspNetCore.DataProtection.Abstractions=own
Microsoft.AspNetCore.DataProtection.Extensions=own Microsoft.AspNetCore.Diagnostics=own
Microsoft.AspNetCore.Diagnostics.Abstractions=own Microsoft.AspNetCore.Diagnostics.HealthChecks=own
Microsoft.AspNetCore.HostFiltering=own Microsoft.AspNetCore.Hosting=own Microsoft.AspNetCore.Hosting.Abstractions=own
Microsoft.AspNetCore.Hosting.Server.Abstractions=own Microsoft.AspNetCore.Html.Abstractions=own
Microsoft.AspNetCore.Http=own Microsoft.AspNetCore.Http.Abstractions=own Microsoft.AspNetCore.Http.Connections=own
Microsoft.AspNetCore.Http.Connections.Common=own Microsoft.AspNetCore.Http.Extensions=own
Microsoft.AspNetCore.Http.Features=own Microsoft.AspNetCore.Http.Results=-/6:own
Microsoft.AspNetCore.HttpLogging=-/6:own Microsoft.AspNetCore.HttpOverrides=own Microsoft.AspNetCore.HttpsPolicy=own
Microsoft.AspNetCore.Identity=own Microsoft.AspNetCore.Localization=own Microsoft.AspNetCore.Localization.Routing=own
Microsoft.AspNetCore.Metadata=own Microsoft.AspNetCore.Mvc=own Microsoft.AspNetCore.Mvc.Abstractions=own
Microsoft.AspNetCore.Mvc.ApiExplorer=own Microsoft.AspNetCore.Mvc.Core=own Microsoft.AspNetCore.Mvc.Cors=own
Microsoft.AspNetCore.Mvc.DataAnnotations=own Microsoft.AspNetCore.Mvc.Formatters.Json=own
Microsoft.AspNetCore.Mvc.Formatters.Xml=own Microsoft.AspNetCore.Mvc.Localization=own
Microsoft.AspNetCore.Mvc.Razor=own Microsoft.AspNetCore.Mvc.RazorPages=own Microsoft.AspNetCore.Mvc.TagHelpers=own
Microsoft.AspNetCore.Mvc.ViewFeatures=own Microsoft.AspNetCore.OutputCaching=-/7:own
Microsoft.AspNetCore.RateLimiting=-/7:own Microsoft.AspNetCore.Razor=own Microsoft.AspNetCore.Razor.Runtime=own
Microsoft.AspNetCore.RequestDecompression=-/7:own Microsoft.AspNetCore.ResponseCaching=own
Microsoft.AspNetCore.ResponseCaching.Abstractions=own Microsoft.AspNetCore.ResponseCompression=own
Microsoft.AspNetCore.Rewrite=own Microsoft.AspNetCore.Routing=own Microsoft.AspNetCore.Routing.Abstractions=own
Microsoft.AspNetCore.Server.HttpSys=own Microsoft.AspNetCore.Server.IIS=own
Microsoft.AspNetCore.Server.IISIntegration=own Microsoft.AspNetCore.Server.Kestrel=own
Microsoft.AspNetCore.Server.Kestrel.Core=own Microsoft.AspNetCore.Server.Kestrel.Transport.NamedPipes=-/8:own
Microsoft.AspNetCore.Server.Kestrel.Transport.Quic=-/6:own Microsoft.AspNetCore.Server.Kestrel.Transport.Sockets=own
Microsoft.AspNetCore.Session=own Microsoft.AspNetCore.SignalR=own Microsoft.AspNetCore.SignalR.Common=own
Microsoft.AspNetCore.SignalR.Core=own Microsoft.AspNetCore.SignalR.Protocols.Json=own
Microsoft.AspNetCore.StaticAssets=-/9:own Microsoft.AspNetCore.StaticFiles=own Microsoft.AspNetCore.WebSockets=own
Microsoft.AspNetCore.WebUtilities=own Microsoft.Extensions.Caching.Abstractions=own
Microsoft.Extensions.Caching.Memory=own Microsoft.Extensions.Configuration=own
Microsoft.Extensions.Configuration.Abstractions=own Microsoft.Extensions.Configuration.Binder=own
Microsoft.Extensions.Configuration.CommandLine=own Microsoft.Extensions.Configuration.EnvironmentVariables=own
Microsoft.Extensions.Configuration.FileExtensions=own Microsoft.Extensions.Configuration.Ini=own
Microsoft.Extensions.Configuration.Json=own Microsoft.Extensions.Configuration.KeyPerFile=own
Microsoft.Extensions.Configuration.UserSecrets=own Microsoft.Extensions.Configuration.Xml=own
Microsoft.Extensions.DependencyInjection=own Microsoft.Extensions.DependencyInjection.Abstractions=own
Microsoft.Extensions.Diagnostics=-/8:own Microsoft.Extensions.Diagnostics.Abstractions=-/8:own
Microsoft.Extensions.Diagnostics.HealthChecks=own Microsoft.Extensions.Diagnostics.HealthChecks.Abstractions=own
Microsoft.Extensions.Features=-/6:own Microsoft.Extensions.FileProviders.Abstractions=own
Microsoft.Extensions.FileProviders.Composite=own Microsoft.Extensions.FileProviders.Embedded=own/10:-
Microsoft.Extensions.FileProviders.Physical=own Microsoft.Extensions.FileSystemGlobbing=own
Microsoft.Extensions.Hosting=own Microsoft.Extensions.Hosting.Abstractions=own Microsoft.Extensions.Http=own
Microsoft.Extensions.Identity.Core=own Microsoft.Extensions.Identity.Stores=own Microsoft.Extensions.Localization=own
Microsoft.Extensions.Localization.Abstractions=own Microsoft.Extensions.Logging=own
Microsoft.Extensions.Logging.Abstractions=own Microsoft.Extensions.Logging.Configuration=own
Microsoft.Extensions.Logging.Console=own Microsoft.Extensions.Logging.Debug=own
Microsoft.Extensions.Logging.EventLog=own Microsoft.Extensions.Logging.EventSource=own
Microsoft.Extensions.Logging.TraceSource=own Microsoft.Extensions.ObjectPool=own Microsoft.Extensions.Options=own
Microsoft.Extensions.Options.ConfigurationExtensions=own Microsoft.Extensions.Options.DataAnnotations=own
Microsoft.Extensions.Primitives=own Microsoft.Extensions.Validation=-/10:own Microsoft.Extensions.WebEncoders=own
Microsoft.JSInterop=own Microsoft.Net.Http.Headers=own Microsoft.Win32.SystemEvents=4.7/5:-
System.Diagnostics.EventLog=4.7/5:own System.Drawing.Common=4.7/5:- System.Formats.Cbor=-/10:own
System.IO.Pipelines=4.7/5:own System.Security.Cryptography.Cng=4.7/5:own/6:4.6/10:5.0
System.Security.Cryptography.Pkcs=-/11:own System.Security.Cryptography.Xml=4.7/5:own
System.Security.Permissions=4.7/5:own/6:- System.Threading.RateLimiting=-/7:own
System.Windows.Extensions=4.7/5:own/6:-
"""
#: Name = highest version in .NET Standard 2.0, and after ``/`` in 2.1 where that differs.
_STANDARD = """
Microsoft.Win32.Primitives=4.3.0 System.AppContext=4.3.0 System.Buffers=-/4.6.1 System.Collections=4.3.0
System.Collections.Concurrent=-/4.3.0 System.Collections.NonGeneric=4.3.0 System.Collections.Specialized=4.3.0
System.ComponentModel=4.3.0 System.ComponentModel.EventBasedAsync=4.3.0 System.ComponentModel.Primitives=4.3.0
System.ComponentModel.TypeConverter=4.3.0 System.Console=4.3.1 System.Data.Common=4.3.0
System.Diagnostics.Contracts=4.3.0 System.Diagnostics.Debug=4.3.0 System.Diagnostics.FileVersionInfo=4.3.0
System.Diagnostics.Process=4.3.0 System.Diagnostics.StackTrace=4.3.0 System.Diagnostics.TextWriterTraceListener=4.3.0
System.Diagnostics.Tools=4.3.0 System.Diagnostics.TraceSource=4.3.0 System.Diagnostics.Tracing=4.3.0
System.Drawing.Primitives=4.3.0 System.Dynamic.Runtime=4.3.0 System.Globalization=4.3.0
System.Globalization.Calendars=4.3.0 System.Globalization.Extensions=4.3.0 System.IO=4.3.0 System.IO.Compression=4.3.0
System.IO.Compression.ZipFile=4.3.0 System.IO.FileSystem=4.3.0 System.IO.FileSystem.DriveInfo=4.3.1
System.IO.FileSystem.Primitives=4.3.0 System.IO.FileSystem.Watcher=4.3.0 System.IO.IsolatedStorage=4.3.0
System.IO.MemoryMappedFiles=4.3.0 System.IO.Pipes=4.3.0 System.IO.UnmanagedMemoryStream=4.3.0 System.Linq=4.3.0
System.Linq.Expressions=4.3.0 System.Linq.Parallel=4.3.0 System.Linq.Queryable=4.3.0 System.Memory=-/4.6.3
System.Net.Http=4.3.4 System.Net.NameResolution=4.3.0 System.Net.NetworkInformation=4.3.0 System.Net.Ping=4.3.0
System.Net.Primitives=4.3.1 System.Net.Requests=4.3.0 System.Net.Security=4.3.2 System.Net.Sockets=4.3.0
System.Net.WebHeaderCollection=4.3.0 System.Net.WebSockets=4.3.0 System.Net.WebSockets.Client=4.3.2
System.Numerics.Vectors=-/4.6.1 System.ObjectModel=-/4.3.0 System.Reflection=4.3.0
System.Reflection.DispatchProxy=-/4.5.1 System.Reflection.Emit=-/4.7.0 System.Reflection.Emit.ILGeneration=-/4.7.0
System.Reflection.Emit.Lightweight=-/4.7.0 System.Reflection.Extensions=4.3.0 System.Reflection.Primitives=4.3.0
System.Resources.Reader=4.3.0 System.Resources.ResourceManager=4.3.0 System.Resources.Writer=4.3.0
System.Runtime=4.3.1 System.Runtime.CompilerServices.VisualC=4.3.0 System.Runtime.Extensions=4.3.1
System.Runtime.Handles=4.3.0 System.Runtime.InteropServices=4.3.0
System.Runtime.InteropServices.RuntimeInformation=4.3.0 System.Runtime.Numerics=4.3.0
System.Runtime.Serialization.Formatters=4.3.0 System.Runtime.Serialization.Json=-/4.3.0
System.Runtime.Serialization.Primitives=4.3.0 System.Runtime.Serialization.Xml=4.3.0 System.Security.Claims=4.3.0
System.Security.Cryptography.Algorithms=4.3.1 System.Security.Cryptography.Csp=4.3.0
System.Security.Cryptography.Encoding=4.3.0 System.Security.Cryptography.Primitives=4.3.0
System.Security.Cryptography.X509Certificates=4.3.2 System.Security.Principal=4.3.0 System.Security.SecureString=4.3.0
System.Text.Encoding=4.3.0 System.Text.Encoding.Extensions=4.3.0 System.Text.RegularExpressions=4.3.0
System.Threading=4.3.0 System.Threading.Overlapped=4.3.0 System.Threading.Tasks=4.3.0
System.Threading.Tasks.Extensions=-/4.6.3 System.Threading.Tasks.Parallel=4.3.0 System.Threading.Thread=4.3.0
System.Threading.ThreadPool=4.3.0 System.Threading.Timer=4.3.0 System.ValueTuple=4.6.1 System.Xml.ReaderWriter=4.3.1
System.Xml.XDocument=4.3.0 System.Xml.XmlDocument=4.3.0 System.Xml.XmlSerializer=4.3.0 System.Xml.XPath=4.3.0
System.Xml.XPath.XDocument=4.3.0
"""
#: Native parts of the packages .NET was made of before version 5.
_NATIVE = re.compile(
    r"runtime\.[^.]+(?:\.\d+)*(?:-[^.]+)?\.(?:runtime\.native\.)?(?:system|microsoft\.win32\.primitives)\b.*"
)


def _table(text: str) -> dict[str, list[tuple[int, str]]]:
    found = {}
    for entry in text.split():
        name, _, value = entry.partition("=")
        first, *changes = value.split("/")
        steps = [(3, first), *((int(v), x) for v, _, x in (c.partition(":") for c in changes))]
        found[name.lower()] = steps
    return found


_TABLES = {False: _table(_BASE), True: _table(_WEB)}
_STANDARDS = {n.lower(): v.split("/") for n, _, v in (entry.partition("=") for entry in _STANDARD.split())}


def framework_version(name: str, family: str, version: tuple[int, ...], *, web: bool = False) -> str | None:
    """The highest version of the package ``name`` a framework stands in for, or ``None``.

    ``family`` is ``core`` or ``standard``. ``web`` adds ASP.NET Core's shared framework.
    """
    name = name.lower()
    if family == "standard" and version >= (2, 0):
        found = _STANDARDS.get(name, ["-"])[-1 if version >= (2, 1) else 0]
        return None if found == "-" else found
    if family != "core" or version < (3, 1):
        return None
    if _NATIVE.fullmatch(name):
        return "4.3.32767"
    for part in (True, False) if web else (False,):
        found = "-"
        for major, value in _TABLES[part].get(name, ()):
            if version[0] >= major:
                found = value
        if found != "-":
            return f"{f'{version[0]}.{version[1]}' if found == 'own' else found}.32767"
    return None
