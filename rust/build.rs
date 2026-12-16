fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../assets/quicbraslet.ico");
    println!("cargo:rerun-if-env-changed=PROFILE");

    #[cfg(windows)]
    {
        let is_release = std::env::var("PROFILE").as_deref() == Ok("release");
        let exec_level = if is_release {
            "requireAdministrator"
        } else {
            "asInvoker"
        };
        let mut res = winres::WindowsResource::new();
        let ico = std::path::Path::new("../assets/quicbraslet.ico");
        if ico.exists() {
            res.set_icon("../assets/quicbraslet.ico");
        }
        res.set("ProductName", "QuicBraslet");
        res.set("FileDescription", "QuicBraslet - RFC 9000 QUIC Migration & Anti-DPI Client");
        res.set("LegalCopyright", "MIT License");
        let manifest = format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="2.0.0.0" processorArchitecture="amd64" name="QuicBraslet" type="win32"/>
  <description>QuicBraslet Native Rust Client</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="{exec_level}" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}}"/>
      <supportedOS Id="{{1f676c76-80e1-4239-95bb-83d0f6d0da78}}"/>
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
    </windowsSettings>
  </application>
</assembly>"#
        );
        res.set_manifest(&manifest);
        if let Err(e) = res.compile() {
            println!("cargo:warning=winres compile failed: {}", e);
        }
    }
}
