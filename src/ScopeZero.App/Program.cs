using System.Collections.ObjectModel;
using ScopeZero.App.Features.Plugins;
using ScopeZero.App.Shell;
using Microsoft.Extensions.DependencyInjection;
using Terminal.Gui.App;
using Terminal.Gui.Input;
using Terminal.Gui.ViewBase;
using Terminal.Gui.Views;

Splash.Show(args);

using IApplication app = Application.Create();
app.Init();
Action<Action> dispatch = action => app.Invoke(action);

using Window window = new() { Title = "ScopeZero - troubleshooting multi-tool (Ctrl+Q quits)" };
var host = new FrameView { X = 23, Y = 0, Width = Dim.Fill(), Height = Dim.Fill() };
var brand = new Label
{
    X = 0,
    Y = 0,
    Width = 22,
    Height = 2,
    Text = "  [ >_ ] ScopeZero\n  see everything.",
};
var registrations = new ServiceCollection();
var features = ServiceRegistration.AddServices(registrations, window, host, dispatch);
using var services = registrations.BuildServiceProvider(new ServiceProviderOptions { ValidateOnBuild = true, ValidateScopes = true });
services.GetRequiredService<IPluginHost>().Reload();
_ = services.GetRequiredService<AppearanceController>();
var titles = features.Select(f =>
{
    using var scope = services.CreateScope();
    return f(scope.ServiceProvider).FeatureName;
}).ToList();
var list = new ListView { X = 0, Y = 2, Width = 22, Height = Dim.Fill() };
list.SetSource(new ObservableCollection<string>(titles));

FeatureView? current = null;
IServiceScope? currentScope = null;

void CloseCurrent()
{
    if (current is not null)
    {
        host.Remove(current);
        current = null;
    }

    currentScope?.Dispose();
    currentScope = null;
}

void Show(int index)
{
    if (index < 0 || index >= features.Length)
    {
        return;
    }

    CloseCurrent();
    var scope = services.CreateScope();
    try
    {
        var view = features[index](scope.ServiceProvider);
        host.Title = view.FeatureName;
        host.Add(view);
        current = view;
        currentScope = scope;
    }
    finally
    {
        if (currentScope != scope)
        {
            scope.Dispose();
        }
    }
}

list.ValueChanged += (_, _) => Show(list.SelectedItem ?? 0);
window.KeyDown += (_, key) =>
{
    if (key == Key.Tab && list.HasFocus)
    {
        host.FocusDeepest(NavigationDirection.Forward, TabBehavior.TabStop);
        key.Handled = true;
    }
    else if (key == Key.Tab.WithShift && host.HasFocus)
    {
        list.SetFocus();
        key.Handled = true;
    }
    else if (key == Key.F6)
    {
        if (list.HasFocus)
        {
            host.FocusDeepest(NavigationDirection.Forward, TabBehavior.TabStop);
        }
        else
        {
            list.SetFocus();
        }

        key.Handled = true;
    }
    else if (key == Key.Q.WithCtrl)
    {
        app.RequestStop();
        key.Handled = true;
    }
};

window.Add(brand, list, host);
try
{
    Show(0);
    app.Run(window);
}
finally
{
    CloseCurrent();
}
return 0;
