/*
 * driver.cpp
 *
 * Kernel driver entry point. Creates a device object exposed to user mode
 * via a symbolic link and routes IOCTL_RUN_SCAN to the vulnerability scanner.
 * Uses METHOD_BUFFERED I/O — the kernel allocates and copies the output buffer.
 */

#include "vuln_scanner.h"
#define DEVICE_NAME  L"\\Device\\Ring0VulnAnalyzer"
#define SYMLINK_NAME L"\\DosDevices\\Ring0VulnAnalyzer"

static PDEVICE_OBJECT g_DeviceObject = NULL;
DRIVER_UNLOAD DriverUnload;
VOID DriverUnload(PDRIVER_OBJECT DriverObject)
{
	UNREFERENCED_PARAMETER(DriverObject);
	UNICODE_STRING Symlink = RTL_CONSTANT_STRING(SYMLINK_NAME);
	IoDeleteSymbolicLink(&Symlink);
	if (g_DeviceObject) {
		IoDeleteDevice(g_DeviceObject);
		g_DeviceObject = NULL;
	}
}
DRIVER_DISPATCH DriverCreateClose;
NTSTATUS DriverCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
	UNREFERENCED_PARAMETER(DeviceObject);
	Irp->IoStatus.Status = STATUS_SUCCESS;
	Irp->IoStatus.Information = 0;
	IoCompleteRequest(Irp, IO_NO_INCREMENT);
	return STATUS_SUCCESS;
}
DRIVER_DISPATCH DriverDeviceControl;
NTSTATUS DriverDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
	UNREFERENCED_PARAMETER(DeviceObject);
	PIO_STACK_LOCATION Stack = IoGetCurrentIrpStackLocation(Irp);
	ULONG    Code = Stack->Parameters.DeviceIoControl.IoControlCode;
	ULONG    OutLen = Stack->Parameters.DeviceIoControl.OutputBufferLength;
	NTSTATUS Status = STATUS_INVALID_DEVICE_REQUEST;
	ULONG_PTR Info = 0;

	if (Code == IOCTL_RUN_SCAN) {
		if (OutLen < sizeof(VULN_SCAN_RESULT)) {
			Status = STATUS_BUFFER_TOO_SMALL;
		}
		else {
			VULN_SCAN_RESULT* Out =
				(VULN_SCAN_RESULT*)Irp->AssociatedIrp.SystemBuffer;
			if (!Out) {
				Status = STATUS_INVALID_PARAMETER;
			}
			else {
				ScanModules(Out);
				Status = STATUS_SUCCESS;
				Info = sizeof(VULN_SCAN_RESULT);
			}
		}
	}
	Irp->IoStatus.Status = Status;
	Irp->IoStatus.Information = Info;
	IoCompleteRequest(Irp, IO_NO_INCREMENT);
	return Status;
}
extern "C" NTSTATUS DriverEntry(
	PDRIVER_OBJECT  DriverObject,
	PUNICODE_STRING RegistryPath)
{
	UNREFERENCED_PARAMETER(RegistryPath);
	UNICODE_STRING DevName = RTL_CONSTANT_STRING(DEVICE_NAME);
	UNICODE_STRING Symlink = RTL_CONSTANT_STRING(SYMLINK_NAME);
	NTSTATUS Status = IoCreateDevice(
		DriverObject, 0, &DevName,
		FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN,
		FALSE, &g_DeviceObject);
	if (!NT_SUCCESS(Status)) return Status;
	Status = IoCreateSymbolicLink(&Symlink, &DevName);
	if (!NT_SUCCESS(Status)) {
		IoDeleteDevice(g_DeviceObject);
		g_DeviceObject = NULL;
		return Status;
	}
	DriverObject->DriverUnload = DriverUnload;
	DriverObject->MajorFunction[IRP_MJ_CREATE] = DriverCreateClose;
	DriverObject->MajorFunction[IRP_MJ_CLOSE] = DriverCreateClose;
	DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DriverDeviceControl;
	g_DeviceObject->Flags |= DO_BUFFERED_IO;
	g_DeviceObject->Flags &= ~DO_DEVICE_INITIALIZING;
	return STATUS_SUCCESS;
}