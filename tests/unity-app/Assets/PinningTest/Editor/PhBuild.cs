// Lets a script outside the Editor ask for an Android build: create ph-build.request in the project
// folder; the result (and the APK path) lands in ph-build.result.
using System.IO;
using UnityEditor;
using UnityEditor.Build;
using UnityEditor.Build.Reporting;
using UnityEngine;

[InitializeOnLoad]
static class PhBuild
{
    static double next;
    static readonly string Root = Path.GetDirectoryName(Application.dataPath);

    static PhBuild() => EditorApplication.update += Poll;

    static void Poll()
    {
        if (EditorApplication.timeSinceStartup < next) return;
        next = EditorApplication.timeSinceStartup + 1;
        var request = Path.Combine(Root, "ph-build.request");
        if (!File.Exists(request) || EditorApplication.isCompiling || EditorApplication.isUpdating) return;
        File.Delete(request);
        File.WriteAllText(Path.Combine(Root, "ph-build.result"), "building\n");
        // Picks up script edits made outside the Editor; the build compiles the player scripts itself.
        AssetDatabase.Refresh();
        Build();
    }

    [MenuItem("pinning-haters/Build Android APK")]
    static void Build()
    {
        var target = NamedBuildTarget.Android;
        PlayerSettings.SetApplicationIdentifier(target, "dev.pinninghaters.unityapp");
        PlayerSettings.SetScriptingBackend(target, ScriptingImplementation.IL2CPP);
        PlayerSettings.Android.targetArchitectures = AndroidArchitecture.ARM64;
        var apk = Path.Combine(Root, "Builds", "unityapp.apk");
        var report = BuildPipeline.BuildPlayer(new BuildPlayerOptions
        {
            scenes = new[] { "Assets/Scenes/SampleScene.unity" },
            locationPathName = apk,
            target = BuildTarget.Android,
            options = BuildOptions.None,
        });
        var s = report.summary;
        File.WriteAllText(Path.Combine(Root, "ph-build.result"),
            $"{s.result}\n{apk}\nerrors={s.totalErrors} seconds={(int)s.totalTime.TotalSeconds}\n");
    }
}
