using System.Configuration;
using System.Data;
using System.Windows;
using CommLibrary;
using UtilityManager.ViewModel;
using Microsoft.Extensions.DependencyInjection;
using UC_FileEncryption;
using UC_FileEncryption.ViewModel;
using Microsoft.Extensions.DependencyInjection.Extensions;
using UC_FileEncryption.Dialog;

namespace UtilityManager
{
    /// <summary>
    /// Interaction logic for App.xaml
    /// </summary>
    public partial class App : Application
    {
        public static App Current => (App)Application.Current;
        public IServiceProvider DiService { get; private set; }

        public App()
        {
            DiService = DependencyInjection
                .InitService<MainWindow, MainWindowViewModel>()
                .AddService<IWindowService, WindowService>()
                .AddView<FileEncryption, FileEncryptionViewModel>()
                .AddView<PassWordMsgBox, PassWordMsgBoxViewModel>()
                .BuildServiceProvider();
        }

        protected override void OnStartup(StartupEventArgs e)
        {
            base.OnStartup(e);
            
            DiService.GetRequiredService<MainWindow>().Show();
        }
    }

}
