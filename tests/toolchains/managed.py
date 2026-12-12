"""Rust, Go, JVM and .NET projects."""


def rust_and_go(matrix):
    main = "fn main() {}\n"
    invalid = 'fn count() -> usize { "17" }\n' + main
    matrix.case("rustc", {"probe.rs": main}, {"probe.rs": invalid}, "mismatched types",
                path="probe.rs", artifact="probe")
    cargo = {"Cargo.toml": """\
[package]
name = "probe"
version = "0.1.0"
edition = "2021"
""", "src/main.rs": main}
    matrix.case("cargo", cargo, {"src/main.rs": invalid}, "mismatched types",
                action="check", artifact="target/debug/**/probe*.d")
    matrix.case("cargo", cargo, {"src/main.rs": invalid}, "mismatched types",
                artifact="target/debug/probe", tests={"tests/value.rs": """\
#[test]
fn matrix_mismatch() {
    std::fs::write("tested.ok", "ran").unwrap();
    assert_eq!(17, __EXPECTED__, "matrix_mismatch");
}
"""})

    go = {"go.mod": "module example.org/probe\n\ngo 1.18\n",
          "main.go": "package main\nfunc value() int { return 17 }\nfunc main() {}\n"}
    matrix.case("go", go, {"main.go": "package main\nfunc main() { MissingProbe() }\n"},
                "undefined: MissingProbe", artifact="probe", tests={"main_test.go": """\
package main
import ("os"; "testing")
func TestValue(t *testing.T) {
    if err := os.WriteFile("tested.ok", []byte("ran"), 0600); err != nil { t.Fatal(err) }
    if value() != __EXPECTED__ { t.Fatal("matrix_mismatch") }
}
"""})
    matrix.case("go", go, {"main.go": """\
package main
import "fmt"
func main() { fmt.Printf("%d", "incorrect") }
"""}, "wrong type string", action="check")


JAVA = "public class Probe { public static int value() { return 17; } }\n"
JAVA_TEST = {"src/test/java/ProbeTest.java": """\
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.Test;
import static org.junit.Assert.assertEquals;
public class ProbeTest {
    @Test public void matrix_mismatch() throws Exception {
        Files.writeString(Path.of("tested.ok"), "ran");
        assertEquals("matrix_mismatch", __EXPECTED__, Probe.value());
    }
}
"""}


def jvm(matrix):
    invalid = JAVA.replace("17", "MissingProbe")
    matrix.case("javac", {"Probe.java": JAVA}, {"Probe.java": invalid},
                "MissingProbe|cannot find symbol", path="Probe.java",
                artifact="Probe.class", magic=b"\xca\xfe\xba\xbe")
    matrix.case("kotlinc", {"Probe.kt": "class Probe\n"},
                {"Probe.kt": "fun value() = MissingProbe()\n"}, "MissingProbe",
                path="Probe.kt", artifact="Probe.jar", magic=b"PK")

    source = "src/main/java/Probe.java"
    for extension, plugin in ((".gradle", "id 'java'"), (".gradle.kts", "java")):
        files = {source: JAVA, "settings" + extension: 'rootProject.name = "probe"\n',
                 "build" + extension: "plugins { " + plugin + " }\n" + """\
repositories { mavenCentral() }
dependencies { testImplementation("junit:junit:4.13.2") }
"""}
        matrix.case("gradle", files, {source: invalid}, "MissingProbe|cannot find symbol",
                    name="build" + extension, artifact="build/classes/java/main/Probe.class",
                    tests=JAVA_TEST, normal=True)

    pom = """\
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>org.example</groupId><artifactId>probe</artifactId><version>1</version>
  <properties>
    <maven.compiler.source>17</maven.compiler.source>
    <maven.compiler.target>17</maven.compiler.target>
  </properties>
  <dependencies>
    <dependency>
      <groupId>junit</groupId><artifactId>junit</artifactId>
      <version>4.13.2</version><scope>test</scope>
    </dependency>
  </dependencies>
</project>
"""
    matrix.case("maven", {"pom.xml": pom, source: JAVA}, {source: invalid},
                "MissingProbe|cannot find symbol", artifact="target/classes/Probe.class",
                tests=JAVA_TEST, normal=True)


def dotnet(matrix):
    project = """\
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net8.0</TargetFramework>
    <IsTestProject>true</IsTestProject>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Microsoft.NET.Test.Sdk" Version="17.11.1" />
    <PackageReference Include="xunit" Version="2.9.2" />
    <PackageReference Include="xunit.runner.visualstudio" Version="2.8.2" />
  </ItemGroup>
</Project>
"""
    matrix.case("msbuild", {"Probe.csproj": project, "Value.cs": "public class Value {}\n"},
                {"Value.cs": "public class Value { public int X => MissingProbe; }\n"},
                "CS0103", artifact="bin/Debug/net8.0/Probe.dll", normal=True)
    matrix.case("dotnet", {"Probe.csproj": project, "Value.cs": "public class Value {}\n"},
                {"Value.cs": "public class Value { public int X => MissingProbe; }\n"},
                "CS0103", artifact="bin/Debug/net8.0/Probe.dll", normal=True,
                tests={"ProbeTest.cs": """\
public class ProbeTest {
    [Xunit.Fact]
    public void matrix_mismatch() {
        System.IO.File.WriteAllText("tested.ok", "ran");
        Xunit.Assert.Equal(__EXPECTED__, 17);
    }
}
"""})


def run(matrix):
    rust_and_go(matrix)
    jvm(matrix)
    dotnet(matrix)
