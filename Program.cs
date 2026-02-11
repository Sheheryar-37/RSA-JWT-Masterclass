using SecurityMasterProject.Services;
using Serilog;

var builder = WebApplication.CreateBuilder(args);

// CONFIGURE SERILOG
Log.Logger = new LoggerConfiguration()
    .WriteTo.Console(outputTemplate: "[{Timestamp:HH:mm:ss} {Level:u3}] {Message:lj}{NewLine}{Exception}")
    .CreateLogger();

builder.Host.UseSerilog();

// Add services to the container.
builder.Services.AddControllers();
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen();

// REGISTER OUR MASTERCLASS SERVICE
// We use Singleton so the RSA key stays the same for the lifetime of the app
builder.Services.AddSingleton<IRsaService, RsaService>();

var app = builder.Build();

// Configure the HTTP request pipeline.
if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI();
}

app.UseAuthorization();
app.MapControllers();

app.Run();
